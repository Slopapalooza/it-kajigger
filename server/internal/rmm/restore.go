package rmm

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Agents after a restore from a backup (docs/agent-protocol.md, section 1; docs/self-update.md, section 7).
//
// The restored database is back at the backup's time; agents are not. A device enrolled after the backup, or whose
// key changed after it, is unknown and enrolls again with its deployment ID on its own, which needs nothing here.
// Two cases do:
//
//   - A device removed before the backup and installed again after it: the restored removal refuses its
//     re-enrollment. For readmitWindow after a restore, a removal older than the backup lets it in, and the device is
//     listed so a technician can remove it again if it should stay removed.
//   - A device of a client created after the backup: its deployment ID is unknown. Agents keep it and try again
//     every 6 hours for 30 days; the attempts are listed, and an administrator can give the ID to the client
//     (deploy_id_aliases), after which its agents enroll into it.
//
// The fix-ups below move what agents check against replays past anything issued after the backup.

const (
	readmitWindow = 14 * 24 * time.Hour
	unknownWindow = 30 * 24 * time.Hour
	// At most this many rows per restore: enrollment is open to anyone, and the list is for people to read.
	maxRestoreAgents = 500
)

func (m *module) installRestoreHooks() {
	// The signed publisher list: the stored one is sent again while the publishers are unchanged, but agents may
	// hold a list numbered after the backup and refuse lower numbers. Without a stored list the next one is
	// numbered from the current time, above anything issued before the restore.
	m.a.OnRestore("signing_list", func(ctx context.Context, tx pgx.Tx, _ app.Restore) error {
		_, err := tx.Exec(ctx, `delete from signing_lists`)
		return err
	})
	// Agent updates asked for or under way at the backup's time may have finished since; offered again, they could
	// move devices back to an older build, and attempts still marked started would count as failures.
	m.a.OnRestore("agent_updates", func(ctx context.Context, tx pgx.Tx, _ app.Restore) error {
		if _, err := tx.Exec(ctx, `update devices set agent_update_requested = null where agent_update_requested is not null`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `delete from agent_update_attempts where status in ('offered', 'started')`)
		return err
	})
	// Jobs: one still open at the backup's time may have run since, and sent again it would run twice (a script, a
	// restart); it is canceled, to be run again if still needed. Agents keep finished results on disk and send them
	// after reconnecting, matched by job id: new job ids start far above any the lost database gave out, so such a
	// result never lands on a new job.
	m.a.OnRestore("jobs", func(ctx context.Context, tx pgx.Tx, _ app.Restore) error {
		if _, err := tx.Exec(ctx, `update jobs set status = 'canceled', finished_at = now(),
			error = 'The server was restored from a backup taken before this job finished. Run it again if it is still needed.'
			where status in ('queued', 'sent', 'running')`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `select setval(pg_get_serial_sequence('jobs', 'id'), coalesce((select max(id) from jobs), 0) + 1000000)`)
		return err
	})
	// File library: agents keep what they placed by file and version number, and report a file's signature once per
	// version number. New numbers start far above any the lost database gave out, so a file uploaded again after the
	// restore is never taken for the one that had its number.
	m.a.OnRestore("library", func(ctx context.Context, tx pgx.Tx, _ app.Restore) error {
		for _, table := range []string{"library_files", "library_versions"} {
			if _, err := tx.Exec(ctx, `select setval(pg_get_serial_sequence($1, 'id'), coalesce(max(id), 0) + 1000000)
				from `+table, table); err != nil {
				return err
			}
		}
		return nil
	})
	// Ghost Shell: workspaces open at the backup's time are closed (they may have been closed since, and would be
	// reopened), and new workspace ids start far above any the lost database may have given out, so an agent never
	// sees a known id with an older generation.
	m.a.OnRestore("ghost_shell", func(ctx context.Context, tx pgx.Tx, _ app.Restore) error {
		if _, err := tx.Exec(ctx, `update ghost_workspaces set state = 'closed', closed_at = now(),
			close_reason = 'The server was restored from a backup.' where state in ('requested', 'ready', 'reconnecting')`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `select setval(pg_get_serial_sequence('ghost_workspaces', 'id'),
			coalesce((select max(id) from ghost_workspaces), 0) + 1000000)`)
		return err
	})
}

// readmitAfterRestore returns the recent restore when a removal from before its backup should let a device's own
// re-enrollment in, or nil.
func (m *module) readmitAfterRestore(ctx context.Context, removedAt time.Time) *app.Restore {
	r := m.a.RecentRestore(ctx, readmitWindow)
	if r == nil || !removedAt.Before(r.BackupTakenAt) {
		return nil
	}
	return r
}

// noteReadmitted lists a device a restore let back in.
func (m *module) noteReadmitted(ctx context.Context, r *app.Restore, deployID string, clientID, deviceID int64, machineID, hostname, ip string) {
	var dep *string
	if _, err := uuid.Parse(deployID); err == nil {
		dep = &deployID
	}
	if _, err := m.a.DB.Exec(ctx, `insert into restore_agents(restore_run, what, deploy_id, client_id, device_id, machine_id, hostname, ip)
		values($1, 'readmitted', $2::text::uuid, $3, $4, $5, $6, $7)
		on conflict (what, (coalesce(deploy_id::text, '')), machine_id) do update set attempts = restore_agents.attempts + 1,
			last_at = now(), device_id = excluded.device_id, hostname = excluded.hostname, ip = excluded.ip, resolved_at = null, resolution = ''`,
		r.RunID, dep, clientID, deviceID, machineID, hostname, ip); err != nil {
		slog.Warn("note a device readmitted after a restore", "err", err)
	}
}

// noteUnknownDeployID lists an agent's own re-enrollment with a deployment ID this server does not know, when the
// server was restored recently: the ID may belong to a client created after the backup.
func (m *module) noteUnknownDeployID(ctx context.Context, deployID, machineID, hostname, ip string) {
	r := m.a.RecentRestore(ctx, unknownWindow)
	if r == nil {
		return
	}
	var n int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from restore_agents where restore_run = $1`, r.RunID).Scan(&n); err != nil || n >= maxRestoreAgents {
		return
	}
	if len(machineID) > 200 {
		machineID = machineID[:200]
	}
	if len(hostname) > 255 {
		hostname = hostname[:255]
	}
	if _, err := m.a.DB.Exec(ctx, `insert into restore_agents(restore_run, what, deploy_id, machine_id, hostname, ip)
		select $1, 'unknown_deploy_id', $2::text::uuid, $3, $4, $5
		where not exists(select 1 from device_folders where deploy_id = $2::text::uuid)
		on conflict (what, (coalesce(deploy_id::text, '')), machine_id) do update set attempts = restore_agents.attempts + 1,
			last_at = now(), hostname = excluded.hostname, ip = excluded.ip`,
		r.RunID, deployID, machineID, hostname, ip); err != nil {
		slog.Warn("note an unknown deployment ID after a restore", "err", err)
	}
}

// mountRestoreRoutes: the agents a restore let in or turned away (Server backups). Administrators only.
func (m *module) mountRestoreRoutes(admin chi.Router) {
	h := httpx.H
	admin.Get("/system/restore-agents", h(m.listRestoreAgents))
	admin.Post("/system/restore-agents/{id}/assign", h(m.assignLostDeployID))
	admin.Post("/system/restore-agents/{id}/dismiss", h(m.dismissRestoreAgent))
}

// GET /system/restore-agents: the last restore, and the agents it let in or turned away, newest first.
func (m *module) listRestoreAgents(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	last, err := m.a.LastRestore(ctx)
	if err != nil {
		return err
	}
	out := map[string]any{"restore": last, "items": []map[string]any{}, "readmit_days": int(readmitWindow.Hours() / 24),
		"unknown_days": int(unknownWindow.Hours() / 24)}
	if last == nil {
		httpx.OK(w, out)
		return nil
	}
	rows, err := m.a.QueryMaps(ctx, `select a.id, a.what, a.deploy_id::text as deploy_id, a.client_id, c.name as client_name, a.device_id,
		d.hostname as device_hostname, a.machine_id, a.hostname, a.ip, a.attempts, a.first_at, a.last_at, a.resolved_at, a.resolution
		from restore_agents a left join clients c on c.id = a.client_id left join devices d on d.id = a.device_id
		where a.restore_run = $1 order by a.resolved_at is not null, a.last_at desc limit 500`, last.RunID)
	if err != nil {
		return err
	}
	out["items"] = rows
	httpx.OK(w, out)
	return nil
}

func (m *module) restoreAgent(ctx context.Context, r *http.Request) (id int64, what, deployID string, err error) {
	id, err = strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		return 0, "", "", httpx.NotFound("restore agent")
	}
	var dep *string
	err = m.a.DB.QueryRow(ctx, `select what, deploy_id::text from restore_agents where id = $1`, id).Scan(&what, &dep)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", "", httpx.NotFound("restore agent")
	}
	if dep != nil {
		deployID = *dep
	}
	return id, what, deployID, err
}

// POST /system/restore-agents/{id}/assign {client_id}: gives a lost deployment ID to a client. Its agents enroll
// into the client's root on their next try (within 6 hours) and then take the client's own ID.
func (m *module) assignLostDeployID(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, what, deployID, err := m.restoreAgent(ctx, r)
	if err != nil {
		return err
	}
	if what != "unknown_deploy_id" || deployID == "" {
		return httpx.BadRequest("only an unknown deployment ID can be given to a client")
	}
	var in struct {
		ClientID int64 `json:"client_id"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var name string
	err = m.a.DB.QueryRow(ctx, `select name from clients where id = $1 and archived_at is null`, in.ClientID).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.BadRequest("choose a client")
	}
	if err != nil {
		return err
	}
	var used bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from device_folders where deploy_id = $1::text::uuid)`, deployID).Scan(&used); err != nil {
		return err
	}
	if used {
		return httpx.Conflict("This deployment ID belongs to a client or folder again.")
	}
	u := auth.From(ctx)
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `insert into deploy_id_aliases(deploy_id, client_id, created_by) values($1::text::uuid, $2, $3)
			on conflict (deploy_id) do update set client_id = excluded.client_id, created_at = now(), created_by = excluded.created_by`,
			deployID, in.ClientID, u.Name); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update restore_agents set resolved_at = now(), resolution = $2, client_id = $3
			where what = 'unknown_deploy_id' and deploy_id = $1::text::uuid`, deployID, "Given to "+name+" by "+u.Name, in.ClientID)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "assign_deploy_id", "client", in.ClientID, in.ClientID,
		"Gave the deployment ID "+deployID+", lost in a server restore, to "+name+" (its agents enroll into the client again)")
	httpx.OK(w, map[string]any{"id": id, "client_id": in.ClientID})
	return nil
}

// POST /system/restore-agents/{id}/dismiss: takes an entry off the list (a readmitted device that may stay, or an
// unknown ID nobody claims).
func (m *module) dismissRestoreAgent(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, what, deployID, err := m.restoreAgent(ctx, r)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	if _, err := m.a.DB.Exec(ctx, `update restore_agents set resolved_at = now(), resolution = $2 where id = $1`, id, "Dismissed by "+u.Name); err != nil {
		return err
	}
	m.a.Audit(r, "dismiss", "restore_agent", id, 0, "Dismissed "+what+" "+deployID+" from the agents after the server restore")
	httpx.OK(w, map[string]any{"id": id})
	return nil
}
