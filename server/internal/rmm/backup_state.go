package rmm

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// The state of a backup monitor's jobs. A monitor that takes several jobs (an empty job match, or one with *) keeps
// the latest state of each job it hears from, in backup_monitor_jobs, and is as healthy as its worst one: another
// job's success says nothing about a job that failed. Results that name no job share one state. A monitor that names
// one job has one state for all of its results, whatever they call the job.
//
// Different jobs can go by one name: a datastore's verification and its garbage collection, or one job name on two
// servers. Where a message says which task, plan, or computer it is from, that is the job's part (backupRuleSet), and
// two parts are two jobs, also on a monitor that names one job.
//
// The monitor's schedule asks for a result of any of its jobs, because jobs run at their own times: a weekly job is
// not late after a day. A job is missed by itself only when a technician gave it a schedule of its own.

const (
	// maxMonitorJobs bounds the jobs a monitor keeps, and the removed ones it remembers: senders choose the names.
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
	Untimed   bool       `json:"untimed"` // the latest result is a failure without a time, as the agent found it on record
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
		s.Untimed = res.untimed()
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

// untimed says whether a result is a failure that the agent found on record without a time, such as a database without
// a backup. It is stored once and stands until the product says otherwise.
func (res *backupResult) untimed() bool {
	return res.Status == "failed" && res.Channel == "agent" && res.FinishedAt == nil
}

// backupMonitorJob is one job a monitor hears from.
type backupMonitorJob struct {
	ID   int64  `json:"id"`
	Part string `json:"part"` // what tells it apart from others with its name; "" for nothing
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

// backupJobName is a job's name with the part that tells it apart; "" for results that name neither.
func backupJobName(job, part string) string {
	switch {
	case part == "":
		return job
	case job == "":
		return "Backup without a job name (" + part + ")"
	}
	return job + " (" + part + ")"
}

// several says whether a monitor watches more than one job, each with its own state.
func (mon *backupMonitor) several() bool {
	return !namesOneJob(mon.JobMatch) || len(mon.Jobs) > 1
}

// The SQL Server report's names for databases ("Database Sales", with an instance "Database Sales (SQLEXPRESS)"), and
// those of the system databases, which many servers never back up.
var (
	sqlDatabase       = regexp.MustCompile(`(?i)^Database \S`)
	sqlSystemDatabase = regexp.MustCompile(`(?i)^Database (master|model|msdb)( \([^()]+\))?$`)
)

// noBackupOnRecord says whether a job is a database that SQL Server has no backup of.
func (mon *backupMonitor) noBackupOnRecord(j *backupMonitorJob) bool {
	return mon.Source == "sql_server" && j.Status == "failed" && j.Untimed && sqlDatabase.MatchString(j.Job)
}

// neverBackedUp says whether a job is a system database that never had a backup as far as the monitor knows. A monitor
// that takes several jobs shows it without counting it as a problem.
func (mon *backupMonitor) neverBackedUp(j *backupMonitorJob) bool {
	return mon.several() && mon.noBackupOnRecord(j) && j.SuccessAt == nil && sqlSystemDatabase.MatchString(j.Job)
}

// ---------------------------------------------------------------- health

// backupVerdict is the state of one job, or of the monitor's own schedule and channels (Job nil).
type backupVerdict struct {
	Job    *backupMonitorJob
	Health string // failed | blocked | missed | warning | running | pending (no backup yet) | ok
	Reason string
	Alert  bool
}

var backupHealthRank = map[string]int{"failed": 0, "blocked": 1, "missed": 2, "warning": 3, "running": 4, "pending": 5, "ok": 6}

// jobSubject names a job in the monitor's health: by its name, unless the monitor has only that one job to speak of.
func (mon *backupMonitor) jobSubject(j *backupMonitorJob) string {
	name := backupJobName(strings.TrimSpace(j.Job), j.Part)
	switch {
	case len(mon.Jobs) < 2 && (j.Job == "" || strings.EqualFold(strings.TrimSpace(j.Job), strings.TrimSpace(mon.JobMatch))):
		return "The last backup"
	case name == "":
		return "A backup without a job name"
	}
	return name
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
	// A database without a backup is on record, not a run that failed: it is stored once, so there is nothing to count.
	noBackup := mon.noBackupOnRecord(j)
	failureAlerts := mon.AlertFailure && (j.Failures >= mon.FailuresToAlert || noBackup)
	late, why := false, ""
	if mon.Schedule.Type == "failures" {
		h := mon.quietHours()
		if j.ResultAt == nil || now.Sub(*j.ResultAt) >= time.Duration(h*float64(time.Hour)) {
			return backupVerdict{Job: j, Health: "ok", Reason: "No problem reported in the last " + hoursText(h)}
		}
	} else if j.Schedule != nil && mon.several() {
		late, why = j.Schedule.missed(j.ResultAt, j.CreatedAt, mon.location(), now)
	}
	switch {
	case !late && mon.neverBackedUp(j):
		return backupVerdict{Job: j, Health: "pending", Reason: with(subject + " has no backup yet")}
	case noBackup && j.SuccessAt == nil && !late:
		return backupVerdict{Job: j, Health: "failed", Reason: with(nonEmpty(j.Job, subject) + " has no backup"), Alert: failureAlerts}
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
	// Results that cannot arrive count as a problem before they are missed. With one job, a failure that came last comes
	// first and stands alone; with several, the silence of all of them is a problem of its own.
	if len(mon.Jobs) > 1 || latest == nil || latest.Health != "failed" {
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
	running, succeeded := 0, 0
	var none []string // system databases without a backup
	for _, v := range verdicts {
		switch v.Health {
		case "running":
			running++
		case "pending":
			none = append(none, backupJobName(v.Job.Job, v.Job.Part))
		default:
			succeeded++
		}
	}
	slices.Sort(none)
	noted := ""
	if len(none) > 0 {
		noted = "No backup yet: " + strings.Join(none[:min(len(none), maxNamedJobs)], ", ")
		if len(none) > maxNamedJobs {
			noted += fmt.Sprintf(", and %d more", len(none)-maxNamedJobs)
		}
	}
	switch {
	case running > 1:
		return "running", fmt.Sprintf("%d jobs are running", running), false
	case running == 1:
		return "running", verdicts[0].Reason, false
	case mon.Schedule.Type == "failures":
		return "ok", "No problem reported in the last " + hoursText(mon.quietHours()), false
	case len(none) > 0 && succeeded == 0:
		return "pending", noted, false
	case len(verdicts) == 1:
		return "ok", verdicts[0].Reason, false
	case len(verdicts) > 1:
		reason := fmt.Sprintf("The last backup of each job succeeded (%s)", plural(succeeded, "job"))
		if len(verdicts) >= maxMonitorJobs {
			reason = fmt.Sprintf("The last backup of each job succeeded (%s; a monitor keeps %d at most)", plural(succeeded, "job"), maxMonitorJobs)
		}
		if noted != "" {
			reason += ". " + noted
		}
		return "ok", reason, false
	case mon.LastResultAt != nil:
		return "pending", "Waiting for the next result", false
	}
	return "pending", "Waiting for the first result", false
}

// ---------------------------------------------------------------- storage

// backupJobKey is the job a result counts for.
type backupJobKey struct {
	ID        int64 // its row in backup_monitor_jobs; 0: the monitor does not have it
	Job, Part string
	Removed   bool
}

// findBackupJob finds the job a result counts for on a monitor with the given job match: the one with its name and
// part. tx holds the monitor's row.
//
// The agent and a script on one server say different things about one job: only the script names the computer. The two
// are one job when that is the device that collects for the monitor. Otherwise, with and without a part are two jobs: the
// result may be from another server.
func findBackupJob(ctx context.Context, tx pgx.Tx, mon *backupMonitor, match string, res *backupResult) (backupJobKey, error) {
	key := backupJobKey{Job: stateJob(match, res.Job), Part: res.Part}
	type row struct {
		ID      int64
		Part    *string
		Channel string
		Removed bool
	}
	rows, err := tx.Query(ctx, `select id, part, channel, removed_at is not null from backup_monitor_jobs
		where monitor_id = $1 and lower(job) = lower($2) order by id`, mon.ID, key.Job)
	if err != nil {
		return key, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[row])
	if err != nil {
		return key, err
	}
	known := list[:0]
	for _, r := range list {
		if r.Part == nil {
			// From before parts were read, or before the rules changed: the job's last result says which part it is. When it
			// cannot, the job goes on as the one that reports now.
			part, channel, ok, err := lastBackupPart(ctx, tx, mon, match, key.Job)
			if err != nil {
				return key, err
			}
			if !ok {
				part, channel = key.Part, res.Channel
			}
			tag, err := tx.Exec(ctx, `update backup_monitor_jobs j set part = $2, channel = $3 where id = $1 and not exists (
				select 1 from backup_monitor_jobs o where o.monitor_id = j.monitor_id and lower(o.job) = lower(j.job) and o.id <> j.id
					and lower(coalesce(o.part, '')) = lower($2))`, r.ID, part, channel)
			if err != nil {
				return key, err
			}
			if tag.RowsAffected() == 0 { // that part has a newer state already
				if _, err := tx.Exec(ctx, `delete from backup_monitor_jobs where id = $1`, r.ID); err != nil {
					return key, err
				}
				continue
			}
			r.Part, r.Channel = &part, channel
		}
		known = append(known, r)
	}
	found := slices.IndexFunc(known, func(r row) bool { return strings.EqualFold(*r.Part, key.Part) })
	if key.Part == "" && res.Computer != "" {
		if own := slices.IndexFunc(known, func(r row) bool { return namesComputer(*r.Part, res.Computer) }); own >= 0 {
			found, key.Part = own, *known[own].Part
		}
	}
	if found < 0 && key.Part != "" && mon.AgentDeviceID != nil {
		if own := slices.IndexFunc(known, func(r row) bool { return *r.Part == "" && r.Channel == "agent" }); own >= 0 {
			var computer string
			if err := tx.QueryRow(ctx, `select hostname from devices where id = $1`, *mon.AgentDeviceID).Scan(&computer); err != nil {
				return key, err
			}
			if namesComputer(key.Part, computer) {
				if _, err := tx.Exec(ctx, `update backup_monitor_jobs set part = $2, channel = $3 where id = $1`, known[own].ID, key.Part, res.Channel); err != nil {
					return key, err
				}
				found = own
			}
		}
	}
	if found >= 0 {
		key.ID, key.Removed = known[found].ID, known[found].Removed
	}
	return key, nil
}

// namesComputer says whether a job's part is a computer's name. Windows cuts COMPUTERNAME at 15 characters, and some
// senders add the domain. A SQL Server instance ("SQL01\SALES") is not the computer: the agent puts it in the job's name.
func namesComputer(part, computer string) bool {
	if part == "" || computer == "" {
		return false
	}
	if strings.EqualFold(part, computer) {
		return true
	}
	if net.ParseIP(part) != nil || strings.Contains(part, `\`) {
		return false
	}
	part, _, _ = strings.Cut(part, ".")
	computer, _, _ = strings.Cut(computer, ".")
	short, long := []rune(part), []rune(computer)
	if len(short) > len(long) {
		short, long = long, short
	}
	return strings.EqualFold(part, computer) || len(short) == 15 && strings.EqualFold(string(short), string(long[:15]))
}

// lastBackupPart reads the part of a job from its last result, with the rules of today; ok is false when that result
// does not say.
func lastBackupPart(ctx context.Context, tx pgx.Tx, mon *backupMonitor, match, job string) (part, channel string, ok bool, err error) {
	var runJob, raw string
	err = tx.QueryRow(ctx, `select job, channel, raw from backup_runs
		where monitor_id = $1 and status <> 'running' and (lower(job) = lower($2) or ($3 and job = ''))
		order by least(coalesce(finished_at, received_at), received_at) desc, id desc limit 1`, mon.ID, job, namesOneJob(match)).Scan(&runJob, &channel, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	part, ok = mon.partOfRaw(channel, raw, runJob)
	return part, channel, ok, nil
}

// partOfRaw reads the part of a job from what arrived, as it is stored with a result; ok is false when it does not say.
func (mon *backupMonitor) partOfRaw(channel, raw, job string) (part string, ok bool) {
	if channel == "agent" || channel == "api" {
		return "", mon.AgentDeviceID != nil // without a collecting device, the device that reports is the part
	}
	if strings.TrimSpace(raw) == "" {
		return "", false
	}
	input, err := testInput(backupTestInput{Channel: channel, Text: raw})
	if err != nil {
		return "", false
	}
	if channel == "snmp" && input.get("source") == "" {
		return "", false // stored without the address it came from
	}
	out := mon.ruleSet(channel).evaluate(input)
	if out.Ignored || !strings.EqualFold(out.Job, job) {
		return "", false // read by other rules then
	}
	if channel == "snmp" {
		return mon.trapPart(out.Part, input.get("source")), true
	}
	return out.Part, true
}

// recordBackupJob adds a result to the state of its job. It says whether that brought the monitor to the most jobs it
// keeps. tx holds the monitor's row.
func recordBackupJob(ctx context.Context, tx pgx.Tx, monitorID int64, key backupJobKey, res *backupResult, at time.Time) (full bool, err error) {
	var s backupState
	var removedAt *time.Time
	if key.ID != 0 {
		if err := tx.QueryRow(ctx, `select last_status, last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures, untimed, removed_at
			from backup_monitor_jobs where id = $1`, key.ID).
			Scan(&s.Status, &s.ResultAt, &s.SuccessAt, &s.Message, &s.SizeBytes, &s.Failures, &s.Untimed, &removedAt); err != nil {
			return false, err
		}
	}
	// A result from before the job was removed is no news; a later one brings the job back, from the start.
	if removedAt != nil && !at.After(*removedAt) {
		return false, nil
	}
	if key.ID == 0 || removedAt != nil {
		free, err := makeBackupJobRoom(ctx, tx, monitorID, false)
		full = free == 1
		if err == nil && free == 0 {
			free, err = makeBackupJobRoom(ctx, tx, monitorID, true)
		}
		if err != nil || free == 0 {
			return false, err // the result is in the history; the page says that the monitor has all the jobs it keeps
		}
		s = backupState{}
		// Its last success may be older than the monitor's knowledge of the job.
		if err := tx.QueryRow(ctx, `select max(least(coalesce(finished_at, received_at), received_at)) from backup_runs
			where monitor_id = $1 and lower(job) = lower($2) and (part is null or lower(part) = lower($3)) and status in ('success', 'warning')`,
			monitorID, key.Job, key.Part).Scan(&s.SuccessAt); err != nil {
			return false, err
		}
	}
	// A message that no rule recognizes does not say that the backup ran, so it does not end a failure.
	if res.Unread && s.Status == "failed" {
		return full, nil
	}
	s.take(res, at)
	if key.ID != 0 {
		_, err = tx.Exec(ctx, `update backup_monitor_jobs set job = $2, last_status = $3, last_result_at = $4, last_success_at = $5, last_message = $6,
				last_size_bytes = $7, consecutive_failures = $8, untimed = $9, removed_at = null,
				created_at = case when removed_at is null then created_at else now() end where id = $1`,
			key.ID, key.Job, s.Status, s.ResultAt, s.SuccessAt, s.Message, s.SizeBytes, s.Failures, s.Untimed)
		return full, err
	}
	_, err = tx.Exec(ctx, `insert into backup_monitor_jobs(monitor_id, job, part, channel, last_status, last_result_at, last_success_at, last_message,
			last_size_bytes, consecutive_failures, untimed)
		values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		monitorID, key.Job, key.Part, res.Channel, s.Status, s.ResultAt, s.SuccessAt, s.Message, s.SizeBytes, s.Failures, s.Untimed)
	return full, err
}

// makeBackupJobRoom says how many jobs more a monitor can take. When it has maxMonitorJobs, drop lets go of the healthy
// one that has been quiet the longest. A job with a problem or a due time of its own stays, so no alert ends this way;
// when every job is like that, there is no room.
func makeBackupJobRoom(ctx context.Context, tx pgx.Tx, monitorID int64, drop bool) (free int, err error) {
	count := func() error {
		return tx.QueryRow(ctx, `select greatest(0, $2 - count(*)) from backup_monitor_jobs where monitor_id = $1 and removed_at is null`,
			monitorID, maxMonitorJobs).Scan(&free)
	}
	if err := count(); err != nil || free > 0 || !drop {
		return free, err
	}
	// A product that reports only problems: one that is over counts as healthy.
	if _, err := tx.Exec(ctx, `delete from backup_monitor_jobs where id in (
			select j.id from backup_monitor_jobs j join backup_monitors m on m.id = j.monitor_id
			where j.monitor_id = $1 and j.removed_at is null and j.schedule is null and (j.last_status in ('success', 'running')
				or m.schedule ->> 'type' = 'failures' and j.last_result_at <= now() - interval '1 hour' * coalesce((m.schedule ->> 'hours')::float8, 24))
			order by j.last_status = 'running', coalesce(j.last_result_at, j.created_at)
			limit (select count(*) - $2 + 1 from backup_monitor_jobs where monitor_id = $1 and removed_at is null))`, monitorID, maxMonitorJobs); err != nil {
		return 0, err
	}
	err = count()
	return free, err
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
func knowBackupJob(ctx context.Context, tx pgx.Tx, monitorID int64, match string, key backupJobKey, res *backupResult) (bool, error) {
	if key.ID != 0 {
		return false, nil
	}
	// At the limit, only a job with a problem takes the place of another: a list longer than the limit would otherwise
	// change places at every collection.
	if free, err := makeBackupJobRoom(ctx, tx, monitorID, res.Status == "failed" || res.Status == "warning"); err != nil || free == 0 {
		return false, err
	}
	tag, err := tx.Exec(ctx, `with results as (
			select id, status, message, size_bytes, channel = 'agent' and finished_at is null as untimed,
				least(coalesce(finished_at, received_at), received_at) as at from backup_runs
			where monitor_id = $1 and status <> 'running' and (lower(job) = lower($2) or ($3 and job = '')) and (part is null or lower(part) = lower($4))
		), ranked as (
			select results.*, row_number() over newest_first as n, count(*) filter (where status <> 'failed') over newest_first as good
			from results window newest_first as (order by at desc, id desc)
		)
		insert into backup_monitor_jobs(monitor_id, job, part, channel, last_status, last_result_at, last_success_at, last_message, last_size_bytes,
			consecutive_failures, untimed)
		select $1, $2, $4, $5, status, at, (select max(at) from ranked where status in ('success', 'warning')), message,
			(select size_bytes from ranked where size_bytes is not null order by n limit 1),
			(select count(*) from ranked where status = 'failed' and good = 0), status = 'failed' and untimed
		from ranked where n = 1`, monitorID, key.Job, namesOneJob(match), key.Part, res.Channel)
	if err != nil || tag.RowsAffected() == 0 {
		return false, err
	}
	return true, backupJobChanged(ctx, tx, monitorID)
}

// jobGoesTo takes a job out of the monitors for several jobs that would take a result too, once the result went to a
// more specific one: from then on they no longer hear of the job, so what they last knew of it must not count. claimed
// lists the monitors that would take the result, and as is the result the way each of them reads it.
func (m *module) jobGoesTo(ctx context.Context, to *backupMonitor, claimed []*backupMonitor, as func(*backupMonitor) backupResult) {
	for _, mon := range claimed {
		if mon.ID == to.ID || mon.ClientID != to.ClientID || namesOneJob(mon.JobMatch) {
			continue
		}
		res := as(mon)
		if res.Job == "" {
			continue
		}
		name, err := m.dropBackupJob(ctx, mon, &res)
		if err != nil {
			slog.Warn("backup job moved to another monitor", "monitor", mon.ID, "to", to.ID, "err", err)
		}
		if name == "" {
			continue
		}
		note := fmt.Sprintf(`Job "%s" of backup monitor %s now counts for backup monitor %s, which gets its results`, name, mon.Name, to.Name)
		m.a.LogActivity(ctx, app.Activity{ClientID: mon.ClientID, Kind: "backup.job_moved", Severity: "info", Message: note,
			Data: map[string]any{"backup_monitor_id": mon.ID, "to_backup_monitor_id": to.ID}})
		m.refreshChangedBackupMonitor(ctx, mon.ID, note)
	}
}

// dropBackupJob deletes the job a result would count for and returns its name, "" when the monitor does not have it.
func (m *module) dropBackupJob(ctx context.Context, mon *backupMonitor, res *backupResult) (string, error) {
	tx, err := m.a.DB.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var match string
	if err := tx.QueryRow(ctx, `select job_match from backup_monitors where id = $1 for update`, mon.ID).Scan(&match); err != nil {
		return "", err
	}
	key, err := findBackupJob(ctx, tx, mon, match, res)
	if err != nil || key.ID == 0 || key.Removed || namesOneJob(match) {
		return "", err
	}
	if _, err := tx.Exec(ctx, `delete from backup_monitor_jobs where id = $1`, key.ID); err != nil {
		return "", err
	}
	if err := backupJobChanged(ctx, tx, mon.ID); err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return backupJobName(key.Job, key.Part), nil
}

// forgetBackupParts reads again what tells a monitor's jobs apart, after the rules or senders of the given channels
// changed: a job that has its name to itself goes on under the part its results have from now on.
func forgetBackupParts(ctx context.Context, tx pgx.Tx, monitorID int64, channels []string) error {
	_, err := tx.Exec(ctx, `update backup_monitor_jobs j set part = null where monitor_id = $1 and channel = any($2) and not exists (
		select 1 from backup_monitor_jobs o where o.monitor_id = j.monitor_id and lower(o.job) = lower(j.job) and o.id <> j.id)`, monitorID, channels)
	return err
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
	exec := func(q string, args ...any) error {
		_, err := tx.Exec(ctx, q, args...)
		return err
	}
	if was && is && source != curSource {
		// Another product tells tasks and computers apart in its own way: the job goes on from its latest state.
		tag, err := tx.Exec(ctx, `delete from backup_monitor_jobs where monitor_id = $1 and id is distinct from (select id from backup_monitor_jobs
			where monitor_id = $1 and removed_at is null order by last_result_at desc nulls last limit 1)`, monitorID)
		if err == nil {
			err = exec(`update backup_monitor_jobs set part = null where monitor_id = $1`, monitorID)
		}
		if err != nil {
			return false, err
		}
		if sameMatch {
			if tag.RowsAffected() == 0 {
				return false, nil
			}
			return true, backupJobChanged(ctx, tx, monitorID)
		}
	}
	if sameMatch && (source == curSource || is) {
		return false, nil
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
		// Down to one job: its state goes on, that of each of its parts, and a result without a name counts as that job's.
		if err = exec(`delete from backup_monitor_jobs where monitor_id = $1 and id not in (
				select distinct on (lower(coalesce(part, ''))) id from backup_monitor_jobs
				where monitor_id = $1 and removed_at is null and (job = '' or lower(job) = lower($2))
				order by lower(coalesce(part, '')), last_result_at desc nulls last)`,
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
		return strings.Compare(strings.ToLower(backupJobName(a.Job.Job, a.Job.Part)), strings.ToLower(backupJobName(b.Job.Job, b.Job.Part)))
	})
	out := make([]map[string]any, 0, len(verdicts))
	for _, v := range verdicts {
		j := v.Job
		out = append(out, map[string]any{"id": j.ID, "job": j.Job, "part": j.Part, "health": v.Health, "health_reason": v.Reason, "last_status": j.Status,
			"last_result_at": j.ResultAt, "last_success_at": j.SuccessAt, "last_message": j.Message, "last_size_bytes": j.SizeBytes,
			"consecutive_failures": j.Failures, "schedule": j.Schedule, "created_at": j.CreatedAt})
	}
	return out
}
