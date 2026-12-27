package rmm

// Repairs for Windows updates that keep failing: by a technician from the device's page, or by a policy that allows it
// (patching.auto_repair, off unless an administrator turns it on).
//
// A repair changes a customer's device, so what a policy may do by itself is limited: only for a cause the device shows or
// the error code names, only in the policy's install window, one repair at a time, each repair once per update in 30 days,
// and two repairs at most. After that the device's page says that they did not help. None restarts the device, apart from
// "Restart, then try again", which a policy only does when it restarts devices for updates anyway, with its own delay and
// message.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

const (
	// repairMemory is how long a repair counts as tried, and maxAutoRepairs how many a policy tries for an update meanwhile.
	repairMemory   = 30 * 24 * time.Hour
	maxAutoRepairs = 2
	// repairWindow is how long after its start a policy's repair may still lead to the installs of its window. Later ones wait
	// for the next window, so nothing installs, and restarts the device, in working hours.
	repairWindow = 4 * time.Hour
	// restartPatience is how long after its planned time a restart is waited for.
	restartPatience = 24 * time.Hour
)

const repairCapability = "update_repair"

var updateRepairJobs = map[string]struct {
	Name    string
	Timeout int
}{
	repairReset:   {"Reset the update files", 45 * 60},
	repairSystem:  {"Repair system files", 3 * 3600},
	repairSpace:   {"Free up disk space", 2 * 3600},
	repairRestart: {"Restart", 900},
}

// updateRepair is a repair as the device's page lists it.
type updateRepair struct {
	ID           int64      `json:"id"`
	UpdateID     string     `json:"update_id"`
	Title        string     `json:"title"`
	Repair       string     `json:"repair"`
	Source       string     `json:"source"`
	By           string     `json:"by,omitempty"`
	Status       string     `json:"status"`
	Error        string     `json:"error,omitempty"`
	JobID        *int64     `json:"job_id"`
	InstallJobID *int64     `json:"install_job_id"`
	CreatedAt    time.Time  `json:"created_at"`
	FinishedAt   *time.Time `json:"finished_at"`
}

const repairSelect = `select id, update_id, title, repair, source, created_name, status, coalesce(error, ''), job_id, install_job_id, created_at, finished_at
	from update_repairs`

func scanRepair(r pgx.CollectableRow) (u updateRepair, err error) {
	return u, r.Scan(&u.ID, &u.UpdateID, &u.Title, &u.Repair, &u.Source, &u.By, &u.Status, &u.Error, &u.JobID, &u.InstallJobID, &u.CreatedAt, &u.FinishedAt)
}

// recentRepairs lists a device's repairs that still count as tried, newest first.
func (m *module) recentRepairs(ctx context.Context, deviceID int64) ([]updateRepair, error) {
	rows, err := m.a.DB.Query(ctx, repairSelect+` where device_id = $1 and created_at > now() - make_interval(secs => $2) order by id desc`,
		deviceID, repairMemory.Seconds())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRepair)
}

// activeRepair is the repair that runs on a device, or waits for its restart. Nil when there is none.
func (m *module) activeRepair(ctx context.Context, deviceID int64) (*updateRepair, error) {
	rows, err := m.a.DB.Query(ctx, repairSelect+` where device_id = $1 and status in ('running', 'restarting')`, deviceID)
	if err != nil {
		return nil, err
	}
	u, err := pgx.CollectExactlyOneRow(rows, scanRepair)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// repairBlocked is why no repair can start on the device now, or "".
func (m *module) repairBlocked(deviceID int64) string {
	c := m.hub.get(deviceID)
	switch {
	case c == nil:
		return "The device is offline."
	case !c.caps[repairCapability]:
		return "The agent on this device is too old for repairs. Update the agent first."
	case c.safeMode:
		return "The agent on this device is in safe mode, which allows no changes."
	}
	return ""
}

// repairStart is a repair to start.
type repairStart struct {
	DeviceID    int64
	Update      failingUpdate
	Repair      string
	Source      string // manual | policy
	UserID      int64
	UserName    string
	ThenInstall bool
	Reboot      map[string]any // for a restart: rebootPayload
}

// startRepair queues a repair. It is refused while Windows updates install or another repair runs on the device.
func (m *module) startRepair(ctx context.Context, s repairStart) (int64, error) {
	job, ok := updateRepairJobs[s.Repair]
	if !ok {
		return 0, httpx.BadRequest("repair must be reset_update_files, repair_system_files, free_disk_space, or restart")
	}
	if why := m.repairBlocked(s.DeviceID); why != "" {
		return 0, httpx.Conflict(why)
	}
	var id int64
	err := m.a.DB.QueryRow(ctx, `insert into update_repairs(device_id, update_id, title, repair, cause, source, created_by, created_name, then_install)
		select $1, $2, $3, $4, $5, $6, nullif($7, 0), $8, $9
		where not exists (select 1 from jobs where device_id = $1 and kind in ('patch_install', 'software_upgrade', 'software_install', 'software_uninstall', 'software_replace')
			and status in ('queued', 'sent', 'running'))
		returning id`, s.DeviceID, s.Update.UpdateID, s.Update.Title, s.Repair, s.Update.Cause.Key, s.Source, s.UserID, s.UserName, s.ThenInstall).Scan(&id)
	var dup *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return 0, httpx.Conflict("Something is being installed on this device. Try again when that is done.")
	case errors.As(err, &dup) && dup.Code == "23505":
		return 0, httpx.Conflict("Another repair is still running on this device.")
	case err != nil:
		return 0, err
	}
	spec := jobSpec{DeviceID: s.DeviceID, Kind: "update_repair", Name: job.Name, Source: s.Source, SourceRef: fmt.Sprintf("update_repair:%d", id),
		CreatedBy: s.UserID, Timeout: job.Timeout, ExpiresIn: time.Hour, Payload: map[string]any{"repair": s.Repair}}
	how := "The policy started it."
	if s.Source == "manual" {
		how = "Started by " + nonEmpty(s.UserName, "an API key") + "."
	}
	if s.Repair == repairRestart {
		delay, _ := s.Reboot["delay_minutes"].(int)
		message, _ := s.Reboot["message"].(string)
		spec.Kind, spec.Payload = "reboot", map[string]any{"delay_seconds": delay * 60, "message": message, "force": true}
		if _, err := m.a.DB.Exec(ctx, `update update_repairs set give_up_at = now() + make_interval(secs => $2) where id = $1`, id,
			(time.Duration(delay)*time.Minute + restartPatience).Seconds()); err != nil {
			return 0, err
		}
	}
	jobID, err := m.createJob(ctx, spec)
	if err != nil {
		_, _ = m.a.DB.Exec(context.WithoutCancel(ctx), `update update_repairs set status = 'failed', finished_at = now(), error = 'The repair could not be queued' where id = $1`, id)
		return 0, err
	}
	if _, err := m.a.DB.Exec(context.WithoutCancel(ctx), `update update_repairs set job_id = $2 where id = $1`, id, jobID); err != nil {
		return 0, err
	}
	m.a.LogActivity(ctx, app.Activity{DeviceID: s.DeviceID, UserID: s.UserID, Kind: "patch.repair", Severity: "info",
		Message: fmt.Sprintf("Repair for %s: %s. %s %s", updateName(s.Update), job.Name, strings.TrimSpace(s.Update.Cause.Title), how),
		Data:    map[string]any{"job_id": jobID, "update_id": s.Update.UpdateID, "cause": s.Update.Cause.Key, "repair": s.Repair}})
	return jobID, nil
}

// updateName is an update's title with its error code.
func updateName(u failingUpdate) string {
	if u.Code == "" {
		return u.Title
	}
	return u.Title + " (" + u.Code + ")"
}

// startAutoRepair starts a repair the policy allows for one of the device's failed updates that are due to be tried again.
// It returns whether one started; the installs of this window then follow it.
func (m *module) startAutoRepair(ctx context.Context, deviceID int64, ep *effectivePolicy) bool {
	if !ep.Cfg.Patching.AutoRepair || m.repairBlocked(deviceID) != "" {
		return false
	}
	list, err := m.failingUpdates(ctx, deviceID)
	if err != nil {
		slog.Warn("automatic repair", "device", deviceID, "err", err)
		return false
	}
	reboot := rebootPayload(ep.Cfg.Patching.Reboot)
	for _, u := range list {
		repair := autoRepairFor(u, reboot["mode"] != "none", time.Now())
		if repair == "" {
			continue
		}
		_, err := m.startRepair(ctx, repairStart{DeviceID: deviceID, Update: u, Repair: repair, Source: "policy", ThenInstall: true, Reboot: reboot})
		if err != nil {
			slog.Info("automatic repair not started", "device", deviceID, "err", err)
		}
		return err == nil
	}
	return false
}

// autoRepairFor is the repair a policy may do for a failing update now, or "".
func autoRepairFor(u failingUpdate, mayRestart bool, now time.Time) string {
	repair := u.Cause.auto
	if repair == "" || u.Status != "failed" || (u.RetryAfter != nil && u.RetryAfter.After(now)) || (repair == repairRestart && !mayRestart) {
		return ""
	}
	auto := 0
	for _, r := range u.Repairs {
		if r.Repair == repair {
			return "" // tried already, whoever did
		}
		if r.Source == "policy" {
			auto++
		}
	}
	if auto >= maxAutoRepairs {
		return ""
	}
	return repair
}

// repairRow is a repair that may be over.
type repairRow struct {
	id, deviceID int64
	updateID     string
	repair       string
	source       string
	userID       *int64
	thenInstall  bool
	createdAt    time.Time
	status       string  // of the repair
	job          *string // status of its job; nil when there is none (any more)
	jobError     string
	restarted    bool
	late         bool
}

// advanceRepairs ends the repairs whose job is over, or whose restart happened, and starts what follows them. It runs every
// minute, and for one device when a job of it ends (0: all devices).
func (m *module) advanceRepairs(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select r.id, r.device_id, r.update_id, r.repair, r.source, r.created_by, r.then_install, r.created_at, r.status, j.status, coalesce(j.error, ''),
			coalesce(d.online and d.last_boot_at > r.restart_from and d.last_boot_at < now() - interval '2 minutes', false),
			coalesce(r.give_up_at < now(), false)
		from update_repairs r join devices d on d.id = r.device_id left join jobs j on j.id = r.job_id
		where r.status in ('running', 'restarting') and ($1 = 0 or r.device_id = $1)
			and (r.job_id is not null or r.created_at < now() - interval '5 minutes')`, deviceID)
	if err != nil {
		slog.Warn("update repairs", "err", err)
		return
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (x repairRow, err error) {
		return x, r.Scan(&x.id, &x.deviceID, &x.updateID, &x.repair, &x.source, &x.userID, &x.thenInstall, &x.createdAt, &x.status, &x.job, &x.jobError, &x.restarted, &x.late)
	})
	if err != nil {
		slog.Warn("update repairs", "err", err)
		return
	}
	for _, x := range list {
		m.advanceRepair(ctx, x)
	}
}

// repairStep is what a repair becomes next: its new status ("" when nothing changed) and why it failed.
func repairStep(x repairRow) (status, reason string) {
	if x.status == "restarting" {
		switch {
		case x.restarted:
			return "success", ""
		case x.late:
			return "failed", "The device did not restart."
		}
		return "", ""
	}
	if x.job == nil {
		return "failed", "The job of this repair is gone."
	}
	switch *x.job {
	case "queued", "sent", "running":
		return "", ""
	case "success":
		if x.repair == repairRestart {
			return "restarting", ""
		}
		return "success", ""
	}
	return "failed", nonEmpty(x.jobError, "The job ended with: "+*x.job)
}

func (m *module) advanceRepair(ctx context.Context, x repairRow) {
	status, reason := repairStep(x)
	if status == "" {
		return
	}
	// Whoever changes the row does what follows, so that happens once. The restart may come before the job's answer does.
	tag, err := m.a.DB.Exec(ctx, `update update_repairs set status = $2, error = nullif($3, ''),
			restart_from = case when $2 = 'restarting' then coalesce((select sent_at from jobs where id = job_id), now()) else restart_from end,
			finished_at = case when $2 = 'restarting' then null else now() end
		where id = $1 and status = $4`, x.id, status, clipText(reason, 1000), x.status)
	if err != nil {
		slog.Warn("update repair", "repair", x.id, "err", err)
		return
	}
	if tag.RowsAffected() == 0 || status == "restarting" || !x.thenInstall {
		return
	}
	if err := m.installAfterRepair(ctx, x, status == "success"); err != nil {
		slog.Warn("install after a repair", "repair", x.id, "device", x.deviceID, "err", err)
	}
}

// installAfterRepair tries again what the repair was for. A policy's repair took the place of the installs of its window, so
// those follow it, whether it worked or not. After a technician's repair, only the update it was for.
func (m *module) installAfterRepair(ctx context.Context, x repairRow, worked bool) error {
	var allowed bool
	if err := m.a.DB.QueryRow(ctx, `select approval = 'approved' and coalesce(maintenance_until < now(), true) from devices where id = $1`, x.deviceID).Scan(&allowed); err != nil {
		return err
	}
	ep, err := m.resolvePolicy(ctx, x.deviceID)
	if err != nil {
		return err
	}
	if x.source == "policy" {
		if !allowed || !ep.Cfg.Patching.Enabled || time.Since(x.createdAt) > repairWindow {
			return nil // the next install window
		}
		_, err := m.installApproved(ctx, x.deviceID, ep, "policy", 0, true, false, []int64{})
		return err
	}
	if !worked {
		return nil
	}
	// Only what is approved. One nobody approved, or that was rejected meanwhile, stays as it is.
	var id string
	err = m.a.DB.QueryRow(ctx, `select update_id from device_patches where device_id = $1 and kind = 'os' and update_id = $2 and status in ('approved', 'failed')`,
		x.deviceID, x.updateID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	jobID, err := m.queueWindowsUpdates(ctx, x.deviceID, ep, "manual", deref64(x.userID), []string{id})
	if err != nil {
		return err
	}
	_, err = m.a.DB.Exec(ctx, `update update_repairs set install_job_id = $2 where id = $1`, x.id, jobID)
	return err
}

// POST /rmm/devices/{id}/update-repairs {patch_id, repair, then_install}: a repair by a technician.
func (m *module) repairUpdate(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		PatchID     int64  `json:"patch_id"`
		Repair      string `json:"repair"`
		ThenInstall bool   `json:"then_install"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	if dev.Approval != "approved" {
		return httpx.Conflict("The device is not approved.")
	}
	list, err := m.failingUpdates(ctx, id)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(u failingUpdate) bool { return u.ID == in.PatchID })
	if i < 0 {
		return httpx.NotFound("failing update")
	}
	ep, err := m.resolvePolicy(ctx, id)
	if err != nil {
		return err
	}
	s := repairStart{DeviceID: id, Update: list[i], Repair: in.Repair, Source: "manual", ThenInstall: in.ThenInstall, Reboot: rebootPayload(ep.Cfg.Patching.Reboot)}
	if u := auth.From(ctx); u != nil {
		s.UserID, s.UserName = u.ID, u.Name
	}
	jobID, err := m.startRepair(ctx, s)
	if err != nil {
		return err
	}
	m.a.Audit(r, "run", "device", id, dev.ClientID, fmt.Sprintf("%s on %s for %s", updateRepairJobs[in.Repair].Name, dev.Name, updateName(list[i])))
	httpx.OK(w, map[string]any{"ok": true, "job_id": jobID})
	return nil
}

// pruneUpdateRepairs removes the repairs that no limit and no page looks at any more.
func (m *module) pruneUpdateRepairs(ctx context.Context) {
	if _, err := m.a.DB.Exec(ctx, `delete from update_repairs where finished_at < now() - make_interval(secs => $1)`, (3 * repairMemory).Seconds()); err != nil {
		slog.Error("prune update repairs", "err", err)
	}
}
