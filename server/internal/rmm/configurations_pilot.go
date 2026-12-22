package rmm

// Pilots for configurations: a change goes to some devices first, and to everyone after a technician (or the time
// chosen) releases it. While a pilot runs, configuration_parts holds what the pilot devices get and
// configuration_everyone_parts what the other devices keep, secrets included; everyone_revision is null while the
// other devices do not have the configuration at all (a new one). resolveConfigs picks the side of each device.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// cfgPilot is who a running pilot is for.
type cfgPilot struct {
	ID      int64 // the configuration
	Percent int
}

// cfgPilotBucketed reports whether a device falls into the pilot's share. The share is the same devices every time for
// one configuration, and others for another one.
func cfgPilotBucketed(deviceID int64, p cfgPilot) bool {
	return p.Percent > 0 && pilotBucket(deviceID, p.ID) < p.Percent
}

// inConfigPilot reports whether a device belongs to a pilot: its share, or the devices its group had at the start.
func (m *module) inConfigPilot(ctx context.Context, deviceID int64, p cfgPilot) bool {
	if cfgPilotBucketed(deviceID, p) {
		return true
	}
	var ok bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from configuration_pilot_devices where configuration_id = $1 and device_id = $2)`,
		p.ID, deviceID).Scan(&ok); err != nil {
		slog.Warn("read pilot devices", "configuration", p.ID, "err", err)
	}
	return ok
}

// cfgPilotSets reads every running pilot with its group's devices, for resolving many devices at once.
func (m *module) cfgPilotSets(ctx context.Context) (pilots []cfgPilot, members map[int64]map[int64]bool, err error) {
	rows, err := m.a.DB.Query(ctx, `select c.id, c.pilot_percent, coalesce((select array_agg(pd.device_id) from configuration_pilot_devices pd
		where pd.configuration_id = c.id), '{}') from configurations c where c.rollout_stage = 'pilot' order by c.id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	members = map[int64]map[int64]bool{}
	for rows.Next() {
		var p cfgPilot
		var ids []int64
		if err := rows.Scan(&p.ID, &p.Percent, &ids); err != nil {
			return nil, nil, err
		}
		set := make(map[int64]bool, len(ids))
		for _, id := range ids {
			set[id] = true
		}
		pilots, members[p.ID] = append(pilots, p), set
	}
	return pilots, members, rows.Err()
}

// cfgRolloutInput says who gets a change: everyone, or a pilot first.
type cfgRolloutInput struct {
	Stage        string `json:"stage"` // all | pilot
	GroupID      *int64 `json:"group_id"`
	Percent      int    `json:"percent"`
	ReleaseHours *int   `json:"release_hours"`
}

func (in *cfgRolloutInput) check() error {
	switch {
	case in.Stage != "all" && in.Stage != "pilot":
		return httpx.BadRequest("rollout.stage must be all or pilot")
	case in.Stage == "all":
		if in.GroupID != nil || in.Percent != 0 || in.ReleaseHours != nil {
			return httpx.BadRequest("rollout: a group, a percentage, and an automatic release belong to a pilot")
		}
	case in.Percent < 0 || in.Percent > 100:
		return httpx.BadRequest("rollout.percent must be between 0 and 100")
	case in.Percent == 0 && in.GroupID == nil:
		return httpx.BadRequest("rollout: choose a device group, a percentage of devices, or both for the pilot")
	case in.ReleaseHours != nil && (*in.ReleaseHours < 1 || *in.ReleaseHours > 720):
		return httpx.BadRequest("rollout.release_hours must be between 1 and 720")
	}
	return nil
}

// cfgRollout is a configuration's stage as it is stored.
type cfgRollout struct {
	Pilot            bool
	EveryoneRevision *int
}

func loadCfgRollout(ctx context.Context, tx pgx.Tx, id int64) (cfgRollout, error) {
	var ro cfgRollout
	err := tx.QueryRow(ctx, `select rollout_stage = 'pilot', everyone_revision from configurations where id = $1`, id).Scan(&ro.Pilot, &ro.EveryoneRevision)
	return ro, err
}

// pilotGroupDevices is the devices a group has now, with the group's name. The technician must see the group; the whole
// group counts, whichever clients the technician works with, and a device outside the configuration's scope is ignored
// when it is resolved.
func (m *module) pilotGroupDevices(ctx context.Context, groupID int64) (name string, ids []int64, err error) {
	var uid int64
	admin := true
	if u := auth.From(ctx); u != nil {
		uid, admin = u.ID, u.IsAdmin()
	}
	err = m.a.DB.QueryRow(ctx, `select t.name from device_groups t where t.id = $3 and `+groupVisible, uid, admin, groupID).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil, httpx.BadRequest("rollout.group_id: that device group does not exist")
	}
	if err != nil {
		return "", nil, err
	}
	where, args, err := m.deviceWhere(ctx, map[string][]string{"group_id": {fmt.Sprint(groupID)}})
	if err != nil {
		return "", nil, err
	}
	rows, err := m.a.DB.Query(ctx, `select d.id from devices d where `+where+` and d.approval = 'approved'`, args...)
	if err != nil {
		return "", nil, err
	}
	ids, err = pgx.CollectRows(rows, pgx.RowTo[int64])
	return name, ids, err
}

// pilotPlan is a checked rollout input with its group read, so a transaction only writes.
type pilotPlan struct {
	in        *cfgRolloutInput
	groupName string
	devices   []int64
}

func (m *module) planRollout(ctx context.Context, in *cfgRolloutInput) (*pilotPlan, error) {
	if in == nil {
		return nil, nil
	}
	if err := in.check(); err != nil {
		return nil, err
	}
	p := &pilotPlan{in: in}
	if in.Stage == "pilot" && in.GroupID != nil {
		var err error
		if p.groupName, p.devices, err = m.pilotGroupDevices(ctx, *in.GroupID); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// describePilot says who a pilot is for: "10% of devices and the group Front desk".
func (p *pilotPlan) describe() string {
	var who []string
	if p.in.Percent > 0 {
		who = append(who, fmt.Sprintf("%d%% of devices", p.in.Percent))
	}
	if p.in.GroupID != nil {
		who = append(who, "the group "+p.groupName)
	}
	s := strings.Join(who, " and ")
	if p.in.ReleaseHours != nil {
		s += fmt.Sprintf(", released to everyone after %d hours without a failure", *p.in.ReleaseHours)
	}
	return s
}

// startPilot stores who the pilot is for. With snapshot, the configuration as it is stored now becomes what the other
// devices keep; it must run before the change is saved. A new configuration has nothing to keep.
func startPilot(ctx context.Context, tx pgx.Tx, id int64, p *pilotPlan, snapshot bool) error {
	if snapshot {
		if _, err := tx.Exec(ctx, `delete from configuration_everyone_parts where configuration_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into configuration_everyone_parts(configuration_id, part_id, position, type, settings, secrets_enc, secret_version,
				refused_secret_version)
			select configuration_id, id, position, type, settings, secrets_enc, secret_version, refused_secret_version
			from configuration_parts where configuration_id = $1`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update configurations set everyone_revision = revision, everyone_mode = mode where id = $1`, id); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `update configurations set rollout_stage = 'pilot', pilot_percent = $2, pilot_group_id = $3, pilot_group_name = $4,
			pilot_release_hours = $5, pilot_started_at = now(), pilot_hold = '' where id = $1`,
		id, p.in.Percent, p.in.GroupID, p.groupName, p.in.ReleaseHours); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `delete from configuration_pilot_devices where configuration_id = $1`, id); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `insert into configuration_pilot_devices(configuration_id, device_id) select $1, unnest($2::bigint[])`, id, emptyIfNil(p.devices))
	return err
}

// endPilot gives every device what configuration_parts holds.
func endPilot(ctx context.Context, tx pgx.Tx, id int64) error {
	for _, sql := range []string{
		`delete from configuration_everyone_parts where configuration_id = $1`,
		`delete from configuration_pilot_devices where configuration_id = $1`,
		`update configurations set rollout_stage = 'all', pilot_percent = 0, pilot_group_id = null, pilot_group_name = '', pilot_release_hours = null,
			pilot_started_at = null, pilot_hold = '', everyone_revision = null, everyone_mode = null where id = $1`,
	} {
		if _, err := tx.Exec(ctx, sql, id); err != nil {
			return err
		}
	}
	return nil
}

// applyRollout moves a configuration to the stage a change asks for. changed says whether the change makes a new
// revision; without one there is nothing to try on a pilot. It must run before the change is saved.
func applyRollout(ctx context.Context, tx pgx.Tx, id int64, p *pilotPlan, changed bool) error {
	cur, err := loadCfgRollout(ctx, tx, id)
	if err != nil {
		return err
	}
	switch {
	case p == nil:
		// A change during a pilot goes to the pilot devices, and the wait for the release starts over.
		if cur.Pilot && changed {
			_, err = tx.Exec(ctx, `update configurations set pilot_started_at = now(), pilot_hold = '' where id = $1`, id)
		}
		return err
	case p.in.Stage == "all":
		if cur.Pilot {
			return endPilot(ctx, tx, id)
		}
		return nil
	case !cur.Pilot && !changed:
		return httpx.BadRequest("there is no change to try on a pilot: the settings are the ones every device has")
	}
	return startPilot(ctx, tx, id, p, !cur.Pilot)
}

// POST /rmm/configurations/{id}/rollout/release: end the pilot and give every device its settings.
func (m *module) releaseConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	var state *cfgState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if state, err = m.loadCfgState(ctx, tx, id, true); err != nil {
			return err
		}
		cur, err := loadCfgRollout(ctx, tx, id)
		if err != nil {
			return err
		}
		if !cur.Pilot {
			return httpx.Conflict("no pilot is running: every device has this configuration already")
		}
		if err := endPilot(ctx, tx, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `update configurations set updated_by = nullif($2, 0), updated_at = now() where id = $1`, id, userIDOf(r))
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "release", "configuration", id, cfgAuditClient(state), fmt.Sprintf("Released revision %d of the configuration %s to every device",
		state.Revision, state.Name))
	return m.afterCfgChange(w, r, id, http.StatusOK)
}

// POST /rmm/configurations/{id}/rollout/undo: end the pilot and give its devices back what everyone else has, as a new
// revision. Parts keep their ids. A part whose secret changed during the pilot gets a new secret_version, so the pilot
// devices ask for the earlier secret again.
func (m *module) undoConfigurationPilot(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	uid := userIDOf(r)
	var before, after *cfgState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if before, err = m.loadCfgState(ctx, tx, id, true); err != nil {
			return err
		}
		cur, err := loadCfgRollout(ctx, tx, id)
		if err != nil {
			return err
		}
		if !cur.Pilot {
			return httpx.Conflict("no pilot is running, so there is nothing to undo")
		}
		if cur.EveryoneRevision == nil {
			return httpx.Conflict("no other device has this configuration yet, so there is nothing to go back to. Remove it from its policies instead")
		}
		if _, err := tx.Exec(ctx, `insert into configuration_parts(id, configuration_id, position, type, settings, secrets_enc, secret_version, refused_secret_version)
			select e.part_id, e.configuration_id, e.position, e.type, e.settings, e.secrets_enc, e.secret_version, e.refused_secret_version
				from configuration_everyone_parts e where e.configuration_id = $1
			on conflict (id) do update set position = excluded.position, settings = excluded.settings, secrets_enc = excluded.secrets_enc,
				secret_version = case when configuration_parts.secret_version = excluded.secret_version then excluded.secret_version
					else configuration_parts.secret_version + 1 end,
				refused_secret_version = case when configuration_parts.secret_version = excluded.secret_version then configuration_parts.refused_secret_version end,
				updated_at = now()`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from configuration_parts p where p.configuration_id = $1
			and not exists(select 1 from configuration_everyone_parts e where e.configuration_id = $1 and e.part_id = p.id)`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `update configurations set mode = everyone_mode, revision = revision + 1, updated_by = nullif($2, 0), updated_at = now()
			where id = $1`, id, uid); err != nil {
			return err
		}
		if after, err = m.loadCfgState(ctx, tx, id, false); err != nil {
			return err
		}
		if err := saveRevision(ctx, tx, id, after, fmt.Sprintf("Undid the pilot (back to revision %d)", *cur.EveryoneRevision), uid); err != nil {
			return err
		}
		return endPilot(ctx, tx, id)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "undo_pilot", "configuration", id, cfgAuditClient(after), fmt.Sprintf("Undid the pilot of the configuration %s: %s",
		after.Name, m.describeCfgChanges(ctx, before, after)))
	return m.afterCfgChange(w, r, id, http.StatusOK)
}

// afterCfgChange sends devices the new policy and answers with the configuration.
func (m *module) afterCfgChange(w http.ResponseWriter, r *http.Request, id int64, status int) error {
	m.policies.clear()
	m.refreshPolicies()
	row, err := m.cfgRow(r, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, status, row)
	return nil
}

// releaseDuePilots releases the pilots whose time has come: at least one pilot device has the newest revision, and none
// failed it. Otherwise it holds and says why, once.
func (m *module) releaseDuePilots(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `select c.id, c.name, c.revision, c.pilot_hold,
			(select count(distinct dc.device_id) from device_configurations dc where dc.configuration_id = c.id and dc.pilot and dc.revision = c.revision
				and dc.state = 'failed'),
			(select count(distinct dc.device_id) from device_configurations dc where dc.configuration_id = c.id and dc.pilot and dc.revision = c.revision
				and dc.state in ('applied', 'differs'))
		from configurations c where c.rollout_stage = 'pilot' and c.pilot_release_hours is not null
			and c.pilot_started_at <= now() - make_interval(hours => c.pilot_release_hours)`)
	if err != nil {
		slog.Warn("configuration pilots", "err", err)
		return
	}
	type due struct {
		id              int64
		name, hold      string
		revision        int
		failed, applied int
	}
	var all []due
	for rows.Next() {
		var d due
		if rows.Scan(&d.id, &d.name, &d.revision, &d.hold, &d.failed, &d.applied) == nil {
			all = append(all, d)
		}
	}
	rows.Close()
	released := false
	for _, d := range all {
		hold := ""
		switch {
		case d.failed == 1:
			hold = "1 pilot device failed"
		case d.failed > 1:
			hold = fmt.Sprintf("%d pilot devices failed", d.failed)
		case d.applied == 0:
			hold = "no pilot device has applied it yet"
		}
		if hold != "" {
			if hold == d.hold {
				continue
			}
			if _, err := m.a.DB.Exec(ctx, `update configurations set pilot_hold = $2 where id = $1 and rollout_stage = 'pilot'`, d.id, hold); err != nil {
				slog.Warn("hold configuration pilot", "configuration", d.id, "err", err)
				continue
			}
			if d.failed > 0 && !strings.HasSuffix(d.hold, "failed") {
				m.a.LogActivity(ctx, app.Activity{Kind: "configuration.pilot_held", Severity: "warning",
					Message: fmt.Sprintf("The configuration %s was not released to every device: %s", d.name, hold), Data: map[string]any{"configuration_id": d.id}})
			}
			continue
		}
		done := false
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			// A change saved meanwhile starts the wait over.
			err := tx.QueryRow(ctx, `select true from configurations where id = $1 and rollout_stage = 'pilot' and revision = $2 for update`, d.id, d.revision).Scan(&done)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			return endPilot(ctx, tx, d.id)
		})
		if err != nil {
			slog.Warn("release configuration pilot", "configuration", d.id, "err", err)
			continue
		}
		if done {
			released = true
			m.a.LogActivity(ctx, app.Activity{Kind: "configuration.released", Severity: "success",
				Message: fmt.Sprintf("The pilot of the configuration %s finished without a failure; every device gets revision %d now", d.name, d.revision),
				Data:    map[string]any{"configuration_id": d.id, "revision": d.revision}})
		}
	}
	if released {
		m.policies.clear()
		m.refreshPolicies()
	}
}

// POST /rmm/configurations/{id}/copy {name}: a new configuration with the same parts, stored secrets, scope, and mode. No
// policy lists it yet. While a pilot runs, the copy has the pilot's settings.
func (m *module) copyConfiguration(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.cfgVisible(r, id); err != nil {
		return err
	}
	var in struct {
		Name string `json:"name"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	uid := userIDOf(r)
	var newID int64
	var from string
	var s cfgState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		cur, err := m.loadCfgState(ctx, tx, id, false)
		if err != nil {
			return err
		}
		from, s = cur.Name, cur.clone()
		s.Revision = 1
		for i := range s.Parts {
			p := &s.Parts[i]
			p.ID, p.SecretVersion, p.SecretChanged = 0, 0, len(p.Secrets) > 0
			if p.SecretChanged {
				p.SecretVersion = 1
			}
		}
		// Checks the name; the parts are the stored ones.
		if _, err := (&cfgInput{Name: &in.Name}).apply(&s); err != nil {
			return err
		}
		newID, err = m.insertConfiguration(ctx, tx, &s, "Copied from "+from, uid)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "configuration", newID, cfgAuditClient(&s), fmt.Sprintf("Copied the configuration %s as %s (%s) for %s",
		from, s.Name, partList(s.Parts), m.describeScope(ctx, s.AllClients, s.ClientIDs)))
	row, err := m.cfgRow(r, newID)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// insertConfiguration stores a new configuration at revision 1 with its parts.
func (m *module) insertConfiguration(ctx context.Context, tx pgx.Tx, s *cfgState, note string, uid int64) (int64, error) {
	var id int64
	if err := tx.QueryRow(ctx, `insert into configurations(name, description, all_clients, device_class, mode, revision, created_by, updated_by)
		values($1, $2, $3, $4, $5, 1, nullif($6, 0), nullif($6, 0)) returning id`,
		s.Name, s.Description, s.AllClients, s.DeviceClass, s.Mode, uid).Scan(&id); err != nil {
		return 0, cfgWriteError(err, s.Name)
	}
	if err := setCfgClients(ctx, tx, id, s.ClientIDs); err != nil {
		return 0, err
	}
	if err := m.saveParts(ctx, tx, id, s.Parts); err != nil {
		return 0, err
	}
	return id, saveRevision(ctx, tx, id, s, note, uid)
}

// shapeRollout replaces a row's stored pilot columns with rollout: null, or who the running pilot is for and how it goes.
func shapeRollout(row map[string]any) {
	stage, _ := row["rollout_stage"].(string)
	out := map[string]any{"stage": "pilot", "percent": row["pilot_percent"], "group_id": row["pilot_group_id"], "group_name": row["pilot_group_name"],
		"release_hours": row["pilot_release_hours"], "started_at": row["pilot_started_at"], "releases_at": nil, "hold": row["pilot_hold"],
		"everyone_revision": row["everyone_revision"], "everyone_mode": row["everyone_mode"], "devices": row["pilot_devices"]}
	if at, ok := row["pilot_started_at"].(time.Time); ok {
		if h := numInt64(row["pilot_release_hours"]); h > 0 {
			out["releases_at"] = at.Add(time.Duration(h) * time.Hour)
		}
	}
	for _, k := range []string{"rollout_stage", "pilot_percent", "pilot_group_id", "pilot_group_name", "pilot_release_hours", "pilot_started_at",
		"pilot_hold", "everyone_revision", "everyone_mode", "pilot_devices"} {
		delete(row, k)
	}
	row["rollout"] = nil
	if stage == "pilot" {
		row["rollout"] = out
	}
}
