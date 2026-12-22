package rmm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The state of a backup monitor's jobs. A monitor that takes several jobs (an empty job match, or one with *) keeps
// the latest state of each job it hears from, in backup_monitor_jobs, and is as healthy as its worst one: another
// job's success says nothing about a job that failed. Results that name no job share one state. A monitor that names
// one job has one state for all of its results, whatever they call the job.
//
// The monitor's schedule asks for a result of any of its jobs, because jobs run at their own times: a weekly job is
// not late after a day. A job is missed by itself only when a technician gave it a schedule of its own.

const (
	// maxMonitorJobs bounds the jobs a monitor keeps: senders choose the names.
	maxMonitorJobs = 500
	// maxNamedJobs is how many jobs with a problem a monitor's health reason describes.
	maxNamedJobs = 5
)

// backupState is what results add up to: a job's, or a monitor's over all of its jobs.
type backupState struct {
	Job       string     `json:"job"`         // of the latest result, as it named the job; "" when it named none
	Status    string     `json:"last_status"` // of the latest result; "" before the first
	ResultAt  *time.Time `json:"last_result_at"`
	SuccessAt *time.Time `json:"last_success_at"`
	Message   string     `json:"last_message"`
	SizeBytes *int64     `json:"last_size_bytes"`
	Failures  int        `json:"consecutive_failures"`
}

// take adds a result that happened at the given time.
func (s *backupState) take(res *backupResult, at time.Time) {
	newest := s.ResultAt == nil || !at.Before(*s.ResultAt)
	if res.Status == "running" {
		// A start counts as the latest state only until a result arrives; it is not itself a result. It never
		// replaces a failure: the failed health and its alert stay until a finished result says otherwise.
		if newest && s.Status != "failed" {
			s.Status, s.Message, s.Job = res.Status, res.Message, res.Job
		}
	} else if newest {
		s.Status, s.ResultAt, s.Message, s.Job = res.Status, &at, res.Message, res.Job
		if res.SizeBytes != nil {
			s.SizeBytes = res.SizeBytes
		}
		if res.Status == "failed" {
			s.Failures++
		} else {
			s.Failures = 0
		}
	}
	succeeded := func(t *time.Time) {
		if t != nil && (s.SuccessAt == nil || t.After(*s.SuccessAt)) {
			s.SuccessAt = t
		}
	}
	if res.Status == "success" || res.Status == "warning" {
		succeeded(&at)
	}
	succeeded(res.LastSuccessAt)
}

// backupMonitorJob is one job a monitor hears from.
type backupMonitorJob struct {
	ID int64 `json:"id"`
	backupState
	Schedule  *backupSchedule `json:"schedule"` // when the job's own result is due; nil: not checked by itself
	CreatedAt time.Time       `json:"created_at"`
}

// namesOneJob says whether a job match names a single job, so that every result of the monitor is that job's.
func namesOneJob(match string) bool {
	match = strings.TrimSpace(match)
	return match != "" && !strings.Contains(match, "*")
}

// stateJob is the job a result counts for on a monitor with the given job match.
func stateJob(match, job string) string {
	if namesOneJob(match) {
		return strings.TrimSpace(match)
	}
	return job
}

// ---------------------------------------------------------------- health

// backupVerdict is the state of one job, or of the monitor's own schedule and channels (Job nil).
type backupVerdict struct {
	Job    *backupMonitorJob
	Health string // failed | blocked | missed | warning | running | ok
	Reason string
	Alert  bool
}

var backupHealthRank = map[string]int{"failed": 0, "blocked": 1, "missed": 2, "warning": 3, "running": 4, "ok": 5}

// jobSubject names a job in the monitor's health: by its name, unless the monitor has only that one job to speak of.
func (mon *backupMonitor) jobSubject(j *backupMonitorJob) string {
	switch job := strings.TrimSpace(j.Job); {
	case job != "" && !strings.EqualFold(job, strings.TrimSpace(mon.JobMatch)):
		return job
	case len(mon.Jobs) > 1:
		return "A backup without a job name"
	}
	return "The last backup"
}

// jobVerdict is a job's state by its own results.
func (mon *backupMonitor) jobVerdict(j *backupMonitorJob, now time.Time) backupVerdict {
	subject := mon.jobSubject(j)
	single := subject == "The last backup"
	with := func(s string) string {
		if msg := strings.TrimSpace(j.Message); msg != "" {
			return s + ": " + trimRunes(msg, 600)
		}
		return s
	}
	failureAlerts := mon.AlertFailure && j.Failures >= mon.FailuresToAlert
	late, why := false, ""
	if mon.Schedule.Type == "failures" {
		h := mon.quietHours()
		if j.ResultAt == nil || now.Sub(*j.ResultAt) >= time.Duration(h*float64(time.Hour)) {
			return backupVerdict{Job: j, Health: "ok", Reason: "No problem reported in the last " + hoursText(h)}
		}
	} else if j.Schedule != nil && !namesOneJob(mon.JobMatch) {
		late, why = j.Schedule.missed(j.ResultAt, j.CreatedAt, mon.location(), now)
	}
	switch {
	case j.Status == "failed" && (failureAlerts || !late):
		s := subject + " failed"
		if j.Failures > 1 && single {
			s = fmt.Sprintf("The last %d backups failed", j.Failures)
		} else if j.Failures > 1 {
			s = fmt.Sprintf("%s failed (%d failed results in a row)", subject, j.Failures)
		}
		return backupVerdict{Job: j, Health: "failed", Reason: with(s), Alert: failureAlerts}
	case late:
		return backupVerdict{Job: j, Health: "missed", Reason: subject + ": " + strings.ToLower(why[:1]) + why[1:], Alert: mon.AlertMissed}
	case j.Status == "warning":
		return backupVerdict{Job: j, Health: "warning", Reason: with(subject + " finished with warnings"), Alert: mon.AlertWarning}
	case j.Status == "running":
		if single {
			subject = "A backup"
		}
		return backupVerdict{Job: j, Health: "running", Reason: subject + " is running"}
	}
	return backupVerdict{Job: j, Health: "ok", Reason: subject + " succeeded"}
}

// jobVerdicts gives every job's state, the worst first and among equals the one with the latest result.
func (mon *backupMonitor) jobVerdicts(now time.Time) []backupVerdict {
	out := make([]backupVerdict, 0, len(mon.Jobs))
	for i := range mon.Jobs {
		out = append(out, mon.jobVerdict(&mon.Jobs[i], now))
	}
	slices.SortStableFunc(out, func(a, b backupVerdict) int {
		if d := backupHealthRank[a.Health] - backupHealthRank[b.Health]; d != 0 {
			return d
		}
		return laterFirst(a.Job.ResultAt, b.Job.ResultAt)
	})
	return out
}

func laterFirst(a, b *time.Time) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	return b.Compare(*a)
}

// problems lists what is wrong with a monitor that is on, the worst first: its jobs, and results that are late or
// cannot arrive. A monitor with one job has at most one problem, the worst.
func (mon *backupMonitor) problems(now time.Time) []backupVerdict {
	if !mon.Enabled {
		return nil
	}
	var out []backupVerdict
	var latest *backupVerdict // the job the newest result is from
	verdicts := mon.jobVerdicts(now)
	for i := range verdicts {
		v := &verdicts[i]
		if latest == nil || laterFirst(v.Job.ResultAt, latest.Job.ResultAt) < 0 {
			latest = v
		}
		if backupHealthRank[v.Health] <= backupHealthRank["warning"] {
			out = append(out, *v)
		}
	}
	// Results that cannot arrive count as a problem before they are missed (a failure that came last still comes
	// first).
	if latest == nil || latest.Health != "failed" {
		if blocked := mon.relayProblem(now); blocked != "" {
			out = append(out, backupVerdict{Health: "blocked", Reason: blocked, Alert: mon.AlertMissed})
		} else if late, why := mon.missed(now); late {
			out = append(out, backupVerdict{Health: "missed", Reason: why, Alert: mon.AlertMissed})
		}
	}
	// Among equals the ones that alert come first, so the alert always names what it is about.
	slices.SortStableFunc(out, func(a, b backupVerdict) int {
		if d := backupHealthRank[a.Health] - backupHealthRank[b.Health]; d != 0 || a.Alert == b.Alert {
			return d
		}
		if a.Alert {
			return -1
		}
		return 1
	})
	if len(mon.Jobs) < 2 && len(out) > 1 {
		out = out[:1]
	}
	return out
}

// problemText describes problems in one line, at most maxNamedJobs of them.
func problemText(list []backupVerdict) string {
	if len(list) == 1 {
		return list[0].Reason
	}
	var parts []string
	for i, p := range list {
		if i == maxNamedJobs {
			parts = append(parts, fmt.Sprintf("and %d more", len(list)-i))
			break
		}
		parts = append(parts, trimRunes(p.Reason, 200))
	}
	return strings.Join(parts, "; ")
}

// evaluate gives the monitor's health, why, and whether it should alert.
func (mon *backupMonitor) evaluate(now time.Time) (health, reason string, alert bool) {
	if !mon.Enabled {
		return "paused", "Paused: results are recorded, but nothing alerts", false
	}
	if list := mon.problems(now); len(list) > 0 {
		return list[0].Health, problemText(list), slices.ContainsFunc(list, func(v backupVerdict) bool { return v.Alert })
	}
	verdicts := mon.jobVerdicts(now) // running jobs come first
	running := 0
	for _, v := range verdicts {
		if v.Health == "running" {
			running++
		}
	}
	switch {
	case running > 1:
		return "running", fmt.Sprintf("%d jobs are running", running), false
	case running == 1:
		return "running", verdicts[0].Reason, false
	case mon.Schedule.Type == "failures":
		return "ok", "No problem reported in the last " + hoursText(mon.quietHours()), false
	case len(verdicts) == 1:
		return "ok", verdicts[0].Reason, false
	case len(verdicts) > 1:
		return "ok", fmt.Sprintf("The last backup of each job succeeded (%d jobs)", len(verdicts)), false
	case mon.LastResultAt != nil:
		return "pending", "Waiting for the next result", false
	}
	return "pending", "Waiting for the first result", false
}

// ---------------------------------------------------------------- storage

// recordBackupJob adds a result to the state of its job. tx holds the monitor's row.
func recordBackupJob(ctx context.Context, tx pgx.Tx, monitorID int64, job string, res *backupResult, at time.Time) error {
	var s backupState
	var removedAt *time.Time
	err := tx.QueryRow(ctx, `select last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures, removed_at
		from backup_monitor_jobs where monitor_id = $1 and lower(job) = lower($2)`, monitorID, job).
		Scan(&s.Status, &s.ResultAt, &s.SuccessAt, &s.Message, &s.SizeBytes, &s.Failures, &removedAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if err := makeBackupJobRoom(ctx, tx, monitorID); err != nil {
			return err
		}
	case err != nil:
		return err
	case removedAt != nil:
		// A result from before the job was removed is no news; a later one brings the job back, from the start.
		if !at.After(*removedAt) {
			return nil
		}
		s = backupState{}
	}
	s.take(res, at)
	_, err = tx.Exec(ctx, `insert into backup_monitor_jobs(monitor_id, job, last_status, last_result_at, last_success_at, last_message,
			last_size_bytes, consecutive_failures)
		values($1, $2, $3, $4, $5, $6, $7, $8)
		on conflict (monitor_id, lower(job)) do update set job = excluded.job, last_status = excluded.last_status,
			last_result_at = excluded.last_result_at, last_success_at = excluded.last_success_at, last_message = excluded.last_message,
			last_size_bytes = excluded.last_size_bytes, consecutive_failures = excluded.consecutive_failures, removed_at = null,
			created_at = case when backup_monitor_jobs.removed_at is null then backup_monitor_jobs.created_at else now() end`,
		monitorID, job, s.Status, s.ResultAt, s.SuccessAt, s.Message, s.SizeBytes, s.Failures)
	return err
}

// makeBackupJobRoom lets go of a job when a monitor has maxMonitorJobs: a removed one, else the one that has been
// quiet the longest, and one that failed only when every job did.
func makeBackupJobRoom(ctx context.Context, tx pgx.Tx, monitorID int64) error {
	_, err := tx.Exec(ctx, `delete from backup_monitor_jobs where id in (select id from backup_monitor_jobs where monitor_id = $1
		order by removed_at is null, last_status = 'failed', coalesce(last_result_at, created_at)
		limit greatest(0, (select count(*) from backup_monitor_jobs where monitor_id = $1) - $2 + 1))`, monitorID, maxMonitorJobs)
	return err
}

// backupJobChanged counts a change to a monitor's jobs and keeps the monitor's failures in a row (its jobs' highest).
func backupJobChanged(ctx context.Context, tx pgx.Tx, monitorID int64) error {
	_, err := tx.Exec(ctx, `update backup_monitors set jobs_rev = jobs_rev + 1, consecutive_failures = coalesce(
		(select max(consecutive_failures) from backup_monitor_jobs where monitor_id = $1 and removed_at is null), 0) where id = $1`, monitorID)
	return err
}

// knowBackupJob gives the job of a result that is in the history already its state, when the monitor has none for it:
// a report that repeats a job's last run (an agent collection) shows that the job is still there. A job that was
// removed stays removed. It says whether it added one. tx holds the monitor's row.
func knowBackupJob(ctx context.Context, tx pgx.Tx, monitorID int64, match, job string) (bool, error) {
	var known bool
	if err := tx.QueryRow(ctx, `select exists (select 1 from backup_monitor_jobs where monitor_id = $1 and lower(job) = lower($2))`,
		monitorID, job).Scan(&known); err != nil || known {
		return false, err
	}
	if err := makeBackupJobRoom(ctx, tx, monitorID); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `with results as (
			select id, status, message, size_bytes, least(coalesce(finished_at, received_at), received_at) as at from backup_runs
			where monitor_id = $1 and status <> 'running' and ($3 or lower(job) = lower($2))
		), ranked as (
			select results.*, row_number() over newest_first as n, count(*) filter (where status <> 'failed') over newest_first as good
			from results window newest_first as (order by at desc, id desc)
		)
		insert into backup_monitor_jobs(monitor_id, job, last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures)
		select $1, $2, status, at, (select max(at) from ranked where status in ('success', 'warning')), message,
			(select size_bytes from ranked where size_bytes is not null order by n limit 1),
			(select count(*) from ranked where status = 'failed' and good = 0)
		from ranked where n = 1
		on conflict do nothing`, monitorID, job, namesOneJob(match))
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	return true, backupJobChanged(ctx, tx, monitorID)
}

// rematchBackupJobs keeps a monitor's jobs in line with a changed job match or source, before the change is stored. It
// says whether it did anything.
func rematchBackupJobs(ctx context.Context, tx pgx.Tx, monitorID int64, source, match string) (bool, error) {
	var curSource, curMatch string
	if err := tx.QueryRow(ctx, `select source, job_match from backup_monitors where id = $1 for update`, monitorID).Scan(&curSource, &curMatch); err != nil {
		return false, err
	}
	was, is := namesOneJob(curMatch), namesOneJob(match)
	sameMatch := strings.EqualFold(strings.TrimSpace(curMatch), strings.TrimSpace(match))
	if sameMatch && (source == curSource || is) {
		return false, nil
	}
	exec := func(q string, args ...any) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	}
	var err error
	switch {
	case was && is:
		// The monitor follows its job to a new name.
		err = exec(`update backup_monitor_jobs set job = $2 where monitor_id = $1`, monitorID, strings.TrimSpace(match))
	case source != curSource:
		// Another product's jobs: start again.
		err = exec(`delete from backup_monitor_jobs where monitor_id = $1`, monitorID)
	case is:
		// Down to one job: its state goes on, and a result without a name counts as that job's.
		if err = exec(`delete from backup_monitor_jobs where monitor_id = $1 and id is distinct from (select id from backup_monitor_jobs
				where monitor_id = $1 and removed_at is null and (job = '' or lower(job) = lower($2)) order by last_result_at desc nulls last limit 1)`,
			monitorID, strings.TrimSpace(match)); err == nil {
			err = exec(`update backup_monitor_jobs set job = $2, schedule = null where monitor_id = $1`, monitorID, strings.TrimSpace(match))
		}
	default:
		// The one job a monitor had goes by the name its results use from now on.
		if was {
			if err = exec(`update backup_monitor_jobs j set job = m.last_job from backup_monitors m where m.id = $1 and j.monitor_id = m.id`, monitorID); err != nil {
				break
			}
		}
		var rows pgx.Rows
		if rows, err = tx.Query(ctx, `select id, job from backup_monitor_jobs where monitor_id = $1 and job <> ''`, monitorID); err != nil {
			break
		}
		type named struct {
			ID  int64
			Job string
		}
		var list []named
		if list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[named]); err != nil {
			break
		}
		var drop []int64
		for _, j := range list {
			if !jobMatches(match, j.Job) {
				drop = append(drop, j.ID)
			}
		}
		err = exec(`delete from backup_monitor_jobs where id = any($1)`, drop)
	}
	if err != nil {
		return false, err
	}
	return true, backupJobChanged(ctx, tx, monitorID)
}

// jobRows is what the API shows of a monitor's jobs, those with a problem first.
func (mon *backupMonitor) jobRows(now time.Time) []map[string]any {
	verdicts := mon.jobVerdicts(now)
	slices.SortStableFunc(verdicts, func(a, b backupVerdict) int {
		if d := min(backupHealthRank[a.Health], backupHealthRank["running"]) - min(backupHealthRank[b.Health], backupHealthRank["running"]); d != 0 {
			return d
		}
		return strings.Compare(strings.ToLower(a.Job.Job), strings.ToLower(b.Job.Job))
	})
	out := make([]map[string]any, 0, len(verdicts))
	for _, v := range verdicts {
		j := v.Job
		out = append(out, map[string]any{"id": j.ID, "job": j.Job, "health": v.Health, "health_reason": v.Reason, "last_status": j.Status,
			"last_result_at": j.ResultAt, "last_success_at": j.SuccessAt, "last_message": j.Message, "last_size_bytes": j.SizeBytes,
			"consecutive_failures": j.Failures, "schedule": j.Schedule, "created_at": j.CreatedAt})
	}
	return out
}
