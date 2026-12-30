package rmm

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/fields"
	"kajigger/internal/httpx"
)

const maxJobOutput = 1100000 // a little over the agent's 1 MiB cap

// jobSpec describes work to queue for one device.
type jobSpec struct {
	DeviceID  int64
	Kind      string
	Name      string
	Payload   any
	Source    string // manual | policy | schedule | condition | system
	SourceRef string
	ScriptID  int64
	RunAs     string
	CreatedBy int64
	Timeout   int           // seconds; 0 = 900
	ExpiresIn time.Duration // how long the job may wait for an offline device; 0 = 7 days
	// FailWith records the job as failed at once with this reason, without sending it: a scheduled run that cannot
	// run on the device (a library file not available to its client, an agent too old for it), kept so it shows.
	FailWith string
	// NoFieldSecrets keeps secret custom field values out of a script job: ad hoc code from a technician who may
	// not reveal secrets (review A2-33).
	NoFieldSecrets bool
}

// createJob queues a job and sends it right away when the agent is connected; a Chocolatey job may first wait its
// turn behind others from the same public address (choco_pacing.go).
func (m *module) createJob(ctx context.Context, s jobSpec) (int64, error) {
	if s.Source == "" {
		s.Source = "manual"
	}
	if s.RunAs != "user" {
		s.RunAs = "system"
	}
	if s.Timeout <= 0 {
		s.Timeout = 900
	}
	if s.ExpiresIn <= 0 {
		s.ExpiresIn = 7 * 24 * time.Hour
	}
	payload, err := json.Marshal(s.Payload)
	if err != nil {
		return 0, err
	}
	if s.Payload == nil {
		payload = []byte("{}")
	}
	var id int64
	insert := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}, notBefore *time.Time) error {
		return q.QueryRow(ctx, `insert into jobs(device_id, kind, name, payload, source, source_ref, script_id, run_as, created_by, timeout_seconds, expires_at,
				not_before, field_secrets)
			values($1,$2,$3,$4::text::jsonb,$5,nullif($6,''),nullif($7,0),$8,nullif($9,0),$10, now() + make_interval(secs => $11), $12, $13)
			returning id`, s.DeviceID, s.Kind, s.Name, string(payload), s.Source, s.SourceRef, s.ScriptID, s.RunAs, s.CreatedBy, s.Timeout,
			s.ExpiresIn.Seconds(), notBefore, !s.NoFieldSecrets).Scan(&id)
	}
	if s.FailWith != "" {
		err = m.a.DB.QueryRow(ctx, `insert into jobs(device_id, kind, name, payload, source, source_ref, script_id, run_as, created_by, timeout_seconds,
				status, finished_at, error)
			values($1,$2,$3,$4::text::jsonb,$5,nullif($6,''),nullif($7,0),$8,nullif($9,0),$10,'failed',now(),$11) returning id`,
			s.DeviceID, s.Kind, s.Name, string(payload), s.Source, s.SourceRef, s.ScriptID, s.RunAs, s.CreatedBy, s.Timeout, s.FailWith).Scan(&id)
		if ref := checkRef(s.Source, &s.SourceRef); err == nil && ref != "" {
			m.checkWithoutResult(ctx, s.DeviceID, ref, notRunMessage(s.FailWith))
			m.recomputeHealth(ctx, s.DeviceID)
		}
		return id, err
	}
	if chocoPaced(s.Kind) {
		err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			at, err := chocoSlot(ctx, tx, s.DeviceID)
			if err != nil {
				return err
			}
			return insert(tx, at)
		})
	} else {
		err = insert(m.a.DB, nil)
	}
	if err != nil {
		return 0, err
	}
	m.dispatch(ctx, s.DeviceID)
	return id, nil
}

// unsendable is why a job cannot be sent to its device: something it needs cannot be read. The job fails with it.
type unsendable string

func (u unsendable) Error() string { return string(u) }

// dispatch sends queued jobs to a connected, approved agent. Secrets are opened here, so they exist only in the frame
// sent to the agent. A job whose secrets do not open fails instead of running without them; when the database does not
// answer, the job goes back in the queue.
func (m *module) dispatch(ctx context.Context, deviceID int64) {
	c := m.hub.get(deviceID)
	if c == nil || !c.approved {
		return
	}
	// Jobs taken from the queue are sent whatever becomes of the request that queued one of them (a closed browser).
	ctx = context.WithoutCancel(ctx)
	// Jobs wait while the agent is replacing itself; they go out when it reconnects.
	if m.updateInFlight(ctx, deviceID) {
		return
	}
	rows, err := m.a.DB.Query(ctx, `update jobs set status = 'sent', sent_at = now()
		where id in (select id from jobs where device_id = $1 and status = 'queued' and (expires_at is null or expires_at > now())
			and (not_before is null or not_before <= now())
			order by id limit 25 for update skip locked)
		returning id, sent_at, kind, name, run_as, timeout_seconds, payload, coalesce(script_id, 0), field_secrets, coalesce(note, '')`, deviceID)
	if err != nil {
		slog.Warn("dispatch jobs", "device", deviceID, "err", err)
		return
	}
	var batch []outJob
	for rows.Next() {
		var o outJob
		var name, runAs string
		var timeout int
		if err := rows.Scan(&o.id, &o.taken, &o.kind, &name, &runAs, &timeout, &o.payload, &o.scriptID, &o.secrets, &o.note); err != nil {
			continue
		}
		o.frame = map[string]any{"type": "job", "job_id": o.id, "kind": o.kind, "name": name, "run_as": runAs,
			"timeout_seconds": timeout}
		batch = append(batch, o)
	}
	rows.Close()
	// Send in id order (RETURNING order is not guaranteed).
	slices.SortFunc(batch, func(a, b outJob) int { return cmp.Compare(a.id, b.id) })
	open := m.jobOpener(ctx, c, batch)
	failed := false
	for _, o := range batch {
		payload, note, err := open(o)
		var refused unsendable
		if errors.As(err, &refused) {
			m.failUnsent(ctx, deviceID, o, string(refused))
			failed = true
			continue
		}
		if err != nil {
			slog.Warn("prepare a job", "job", o.id, "device", deviceID, "err", err)
			m.putBack(ctx, o, true) // dispatchHeld tries it again
			continue
		}
		if note != o.note {
			// Not sent without its note: a check's result counts or not by it (ranWithoutFields).
			if _, err := m.a.DB.Exec(ctx, `update jobs set note = nullif($2, '') where id = $1`, o.id, note); err != nil {
				slog.Warn("store a job's note", "job", o.id, "err", err)
				m.putBack(ctx, o, true)
				continue
			}
		}
		o.frame["payload"] = payload
		if !c.push(o.frame) {
			m.putBack(ctx, o, false)
		}
	}
	if failed {
		m.dispatch(ctx, deviceID) // the failed ones made room for jobs past the first 25
	}
}

// putBack returns a job that was taken from the queue and not sent, to be tried again in a minute (wait) or when the
// device connects. When the database does not take that either, housekeeping does it later (putBackUnsent): nothing else
// tells such a job from one the agent has.
func (m *module) putBack(ctx context.Context, o outJob, wait bool) {
	if _, err := m.a.DB.Exec(ctx, `update jobs set status = 'queued', sent_at = null, not_before = case when $3 then now() + interval '1 minute' else not_before end
		where id = $1 and sent_at = $2 and status = 'sent'`, o.id, o.taken, wait); err != nil {
		slog.Warn("put a job back in the queue", "job", o.id, "err", err)
		m.unsent.add(o)
	}
}

// unsentJobs are jobs taken from the queue that were neither sent nor put back, because the database did not answer.
type unsentJobs struct {
	mu   sync.Mutex
	jobs map[int64]time.Time // job id to when it was taken
}

func (u *unsentJobs) add(o outJob) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.jobs == nil {
		u.jobs = map[int64]time.Time{}
	}
	u.jobs[o.id] = o.taken
}

// putBackUnsent puts the jobs in m.unsent back in the queue, due now (dispatchHeld sends them). One that was taken again
// since then has another sent_at, and is left alone.
func (m *module) putBackUnsent(ctx context.Context) {
	m.unsent.mu.Lock()
	defer m.unsent.mu.Unlock()
	if len(m.unsent.jobs) == 0 {
		return
	}
	var ids []int64
	var taken []time.Time
	for id, at := range m.unsent.jobs {
		ids, taken = append(ids, id), append(taken, at)
	}
	if _, err := m.a.DB.Exec(ctx, `update jobs j set status = 'queued', sent_at = null, not_before = now()
		from unnest($1::bigint[], $2::timestamptz[]) as u(id, taken) where j.id = u.id and j.sent_at = u.taken and j.status = 'sent'`, ids, taken); err != nil {
		slog.Warn("put jobs back in the queue", "jobs", len(ids), "err", err)
		return
	}
	clear(m.unsent.jobs)
}

// outJob is a job on its way to the agent.
type outJob struct {
	id       int64
	taken    time.Time // sent_at: when it was taken from the queue
	kind     string
	frame    map[string]any
	payload  json.RawMessage
	scriptID int64
	secrets  bool   // field_secrets
	note     string // as stored, from an earlier sending
}

// jobOpener returns the function that completes a job's payload for connection c: the Chocolatey settings, a script's
// sealed variables, and the custom fields scripts read. What several jobs of the batch need is looked up once. The
// function's error is an unsendable when something stored does not open, and another error when a lookup failed.
func (m *module) jobOpener(ctx context.Context, c *agentConn, batch []outJob) func(outJob) (json.RawMessage, string, error) {
	// Chocolatey jobs carry the Chocolatey for Business settings (choco_business.go).
	choco := sync.OnceValues(func() (map[string]any, error) { return m.chocoSettingsPayload(ctx) })
	// Only variables the script declares secret are opened.
	secret := sync.OnceValues(func() (map[int64]map[string]bool, error) {
		var ids []int64
		for _, o := range batch {
			if o.kind == "script" && o.scriptID > 0 {
				ids = append(ids, o.scriptID)
			}
		}
		return m.secretVarNames(ctx, ids)
	})
	values := map[bool]func() (fields.ScriptValues, error){} // with and without secret field values
	for _, withSecrets := range []bool{true, false} {
		values[withSecrets] = sync.OnceValues(func() (fields.ScriptValues, error) {
			return fields.ScriptEnv(ctx, m.a, c.deviceID, withSecrets)
		})
	}
	return func(o outJob) (json.RawMessage, string, error) {
		switch {
		case chocoSettingKinds[o.kind]:
			settings, err := choco()
			if err != nil && o.kind == "patch_scan" {
				return windowsOnly(o.payload), "Third-party updates were left out of this scan: " + chocoProblemText(err) + ".", nil
			}
			if err != nil || settings == nil {
				return o.payload, "", err
			}
			return withChocoSettings(o.payload, settings), "", nil
		case o.kind == "patch_install":
			// It installs Windows updates only, but a scan follows it.
			if _, err := choco(); err != nil {
				return windowsOnly(o.payload), "", nil
			}
			return o.payload, "", nil
		case o.kind == "script":
			names, err := secret()
			if err != nil {
				return nil, "", err
			}
			payload, err := m.openPayloadVariables(o.payload, names[o.scriptID])
			if err != nil {
				return nil, "", err
			}
			v, err := values[o.secrets]()
			if err != nil {
				return nil, "", err
			}
			return withFields(payload, v, c.caps[scriptFieldsCap])
		case o.kind == bitlockerJobKind || o.kind == bitlockerResumeJob:
			// A job that waited for an offline device meets its agent here for the first time (bitlocker.go).
			why, err := m.bitlockerUnsendable(ctx, c, o.kind)
			if err != nil {
				return nil, "", err
			}
			if why != "" {
				return nil, "", unsendable(why)
			}
		}
		return o.payload, "", nil
	}
}

// notRunMessage is what the alert of a check says that was not sent for this reason.
func notRunMessage(reason string) string {
	return "The check was not run: " + strings.TrimSuffix(reason, ".") + "."
}

// failUnsent ends a job taken from the queue that cannot be sent, with the same follow-up as a job the agent failed. Only
// the updates of a third-party install keep their status and count no failed try: nothing tried them, and the next
// install window should, once the secret is there again.
func (m *module) failUnsent(ctx context.Context, deviceID int64, o outJob, reason string) {
	var name, source string
	var sourceRef *string
	if err := m.a.DB.QueryRow(ctx, `update jobs set status = 'failed', sent_at = null, finished_at = now(), error = $3
		where id = $1 and device_id = $2 and status = 'sent' returning name, source, source_ref`,
		o.id, deviceID, reason).Scan(&name, &source, &sourceRef); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) { // no row: it was canceled meanwhile
			slog.Warn("fail a job that cannot be sent", "job", o.id, "err", err)
			m.unsent.add(o)
		}
		return
	}
	if o.kind == "script" {
		m.afterScript(ctx, deviceID, o.id, source, sourceRef, "failed", nil)
	}
	if ref := checkRef(source, sourceRef); ref != "" {
		m.checkWithoutResult(ctx, deviceID, ref, notRunMessage(reason))
	}
	m.afterJob(ctx, deviceID, o.id, o.kind, name, source, "failed", &reason, nil, nil)
}

// jobLostError is the error of a job the server gave up waiting for (housekeeping). The agent may still send its
// result, after a sleep or a lost connection (it replays final updates after reconnecting): onJobUpdate accepts it.
const jobLostError = "no result was received from the agent"

// requeueLost puts back jobs that were sent but never acknowledged before the connection dropped.
func (m *module) requeueLost(ctx context.Context, deviceID int64) {
	_, _ = m.a.DB.Exec(ctx, `update jobs set status = 'queued', sent_at = null
		where device_id = $1 and status = 'sent' and started_at is null and sent_at < now() - interval '2 minutes'`, deviceID)
}

func (m *module) onJobUpdate(ctx context.Context, c *agentConn, raw []byte) error {
	var u struct {
		JobID    int64           `json:"job_id"`
		Status   string          `json:"status"`
		Output   string          `json:"output"`
		ExitCode *int            `json:"exit_code"`
		Error    *string         `json:"error"`
		Result   json.RawMessage `json:"result"`
		Final    bool            `json:"final"`
	}
	if err := json.Unmarshal(raw, &u); err != nil {
		return err
	}
	u.Output = strings.ToValidUTF8(strings.ReplaceAll(u.Output, "\x00", ""), "�")
	if !u.Final {
		tag, err := m.a.DB.Exec(ctx, `update jobs set status = 'running', started_at = coalesce(started_at, now()),
			output = left(output || $3, $4) where id = $1 and device_id = $2 and status in ('queued','sent','running')`,
			u.JobID, c.deviceID, u.Output, maxJobOutput)
		if err != nil || tag.RowsAffected() > 0 || u.Output == "" {
			return err
		}
		return m.appendLateOutput(ctx, c.deviceID, u.JobID, u.Output)
	}
	if !map[string]bool{"success": true, "failed": true, "timeout": true, "canceled": true}[u.Status] {
		u.Status = "failed"
	}
	var result *string
	if len(u.Result) > 0 && string(u.Result) != "null" && json.Valid(u.Result) {
		s := string(u.Result)
		result = &s
	}
	var kind, name, source string
	var sourceRef *string
	var payload json.RawMessage
	// A job the server timed out for lack of a result still takes the result when it comes (review D1-12): a device
	// that slept through a run replays it after waking, and condition checks and patch results depend on it.
	err := m.a.DB.QueryRow(ctx, `update jobs set status = $3, started_at = coalesce(started_at, now()), finished_at = now(),
			output = left(output || $4, $5), exit_code = $6, error = $7, result = $8::text::jsonb
		where id = $1 and device_id = $2 and (status in ('queued','sent','running') or (status = 'timeout' and error = $9))
		returning kind, name, source, source_ref, payload`,
		u.JobID, c.deviceID, u.Status, u.Output, maxJobOutput, u.ExitCode, u.Error, result, jobLostError).Scan(&kind, &name, &source, &sourceRef, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // already finished or canceled; duplicate final frames are expected after a reconnect
	}
	if err != nil {
		return err
	}
	if kind == "script" {
		m.noteSkippedFields(ctx, u.JobID, u.Result)
		m.afterScript(ctx, c.deviceID, u.JobID, source, sourceRef, u.Status, u.ExitCode)
	}
	m.afterJob(ctx, c.deviceID, u.JobID, kind, name, source, u.Status, u.Error, u.Result, payload)
	// dispatch sends at most 25 jobs at a time; a finished job makes room for the next queued one. Without this,
	// jobs past the first 25 (a bulk run, for example) waited for the next reconnect or new job.
	m.dispatch(ctx, c.deviceID)
	return nil
}

// lateOutputWindow is how long after a job's final update the output of a late `running` update is still kept
// (review D3-04): agents 0.1.41 and older sometimes send the final update before their last output frames.
const lateOutputWindow = 60 * time.Second

// lateFieldLine is a KJ-FIELD or KJ-CLIENT-FIELD line (fields.ParseOutput): in late output it is not applied, and its
// value is masked, since it may set a secret field.
var lateFieldLine = regexp.MustCompile(`(?mi)^([ \t]*KJ-(?:CLIENT-)?FIELD[ \t]+[A-Za-z][A-Za-z0-9_]{0,62}[ \t]*=)[^\r\n]*`)

// appendLateOutput adds the output of a `running` update that came after the job's final update to the stored output,
// within lateOutputWindow, without changing the job's status. The job's output was already processed (custom field
// and backup lines), so the late part is only shown: secret field values in it are masked, as in the rest of the
// stored output, and so is every value a KJ-FIELD line in it sets. A job the server gave up waiting for (jobLostError)
// is left alone: its final update may still come, and is processed whole.
func (m *module) appendLateOutput(ctx context.Context, deviceID, jobID int64, out string) error {
	out = lateFieldLine.ReplaceAllString(out, "${1}********")
	masked, _, err := fields.MaskSecrets(ctx, m.a, deviceID, out)
	if err != nil {
		return err
	}
	_, err = m.a.DB.Exec(ctx, `update jobs set output = left(output || $3, $4)
		where id = $1 and device_id = $2 and status in ('success','failed','timeout','canceled')
			and finished_at > now() - $5::int * interval '1 second' and not (status = 'timeout' and error is not distinct from $6)`,
		jobID, deviceID, masked, maxJobOutput, int(lateOutputWindow/time.Second), jobLostError)
	return err
}

// afterJob records the outcome and applies kind-specific follow-up.
func (m *module) afterJob(ctx context.Context, deviceID, jobID int64, kind, name, source, status string, jobErr *string, result, payload json.RawMessage) {
	label := nonEmpty(name, kind)
	sev, verb := "success", "completed"
	if status != "success" {
		sev, verb = "error", status
		if status == "canceled" {
			sev = "warning"
		}
	}
	msg := fmt.Sprintf("%s %s", label, verb)
	if jobErr != nil && *jobErr != "" {
		msg += ": " + *jobErr
	}
	// Routine successful policy runs stay out of the feed unless they fail; manual work is always logged. Condition
	// checks report through their alert.
	quiet := source == "condition" && (status == "success" || status == "failed")
	if !quiet && (source == "manual" || status != "success" || kind != "inventory") {
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "job." + status, Severity: sev, Message: msg,
			Data: map[string]any{"job_id": jobID, "kind": kind, "source": source}})
	}
	switch kind {
	case "patch_install":
		m.applyPatchResults(ctx, deviceID, status, jobErr, result)
	case "software_upgrade":
		// Updates that fail are marked failed on the device, and alert through the policy's Patch failed condition.
		m.applySoftwareResults(ctx, deviceID, jobID, status, jobErr, payload)
	case "update_repair", "reboot":
		m.advanceRepairs(ctx, deviceID)
	}
	// A failed software_install or software_uninstall raises no alert: it is listed on the device's Software tab and
	// in Software inventory until the package is installed (or removed) after all (software_failures.go).
	m.recomputeHealth(ctx, deviceID)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ---------------------------------------------------------------- script runs

type scriptRow struct {
	ID        int64
	Name      string
	Language  string
	Content   string
	RunAs     string
	Timeout   int
	Variables []scriptVar
}

type scriptVar struct {
	Name     string   `json:"name"`
	Label    string   `json:"label"`
	Type     string   `json:"type"`
	Default  string   `json:"default"`
	Required bool     `json:"required"`
	Options  []string `json:"options"`
}

func (m *module) loadScript(ctx context.Context, id int64) (*scriptRow, error) {
	s := &scriptRow{ID: id}
	var vars []byte
	err := m.a.DB.QueryRow(ctx, `select name, language, content, default_run_as, timeout_seconds, variables from scripts
		where id = $1 and archived_at is null`, id).Scan(&s.Name, &s.Language, &s.Content, &s.RunAs, &s.Timeout, &vars)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("script")
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(vars, &s.Variables)
	return s, nil
}

// scriptJob builds the job for running a library script with the given variable values.
// strict makes missing required variables an error (manual runs); scheduled runs fall back to defaults. Variables of
// type file name library files: the job carries them as files (docs/agent-protocol.md 15.3), and a run that cannot
// have them fails (strict) or is recorded as a failed job (FailWith).
func (m *module) scriptJob(ctx context.Context, s *scriptRow, deviceID int64, values map[string]string, runAs string, strict bool) (jobSpec, error) {
	env := map[string]string{}
	var refs []libraryRef
	if runAs == "" {
		runAs = s.RunAs
	}
	for _, v := range s.Variables {
		if !validEnvName(v.Name) {
			continue
		}
		if v.Type == "file" {
			val := strings.TrimSpace(values[v.Name])
			if val == "" {
				val = strings.TrimSpace(v.Default)
			}
			if val == "" {
				if v.Required && strict {
					return jobSpec{}, httpx.BadRequest("variable " + nonEmpty(v.Label, v.Name) + " is required: choose a library file")
				}
				continue
			}
			fid, err := strconv.ParseInt(val, 10, 64)
			if err != nil || fid <= 0 {
				return jobSpec{}, httpx.BadRequest("variable " + nonEmpty(v.Label, v.Name) + " must name a library file")
			}
			refs = append(refs, libraryRef{Variable: v.Name, FileID: fid})
			continue
		}
		// Only a secret variable carries a sealed value, one the server sealed (a task's or policy's stored value, or
		// the script's default). Anything else in that form is dropped, never opened (review A2-07).
		foreign := func(s string) bool { return sealedLike(s) && (v.Type != "secret" || !isSealed(s)) }
		val, ok := values[v.Name]
		if val == secretPlaceholder || foreign(val) {
			val = "" // a placeholder that reached a run has no value behind it
		}
		if !ok || val == "" {
			val = v.Default
		}
		if foreign(val) {
			val = ""
		}
		if val == "" && v.Required && strict {
			return jobSpec{}, httpx.BadRequest("variable " + nonEmpty(v.Label, v.Name) + " is required")
		}
		if !isSealed(val) && len(val) > 8192 {
			return jobSpec{}, httpx.BadRequest("variable " + v.Name + " is too long")
		}
		// A secret stays sealed in the stored job; dispatch opens it just before sending (openPayloadVariables).
		if v.Type == "secret" && val != "" && !isSealed(val) {
			sealed, err := m.sealValue(val)
			if err != nil {
				return jobSpec{}, err
			}
			val = sealed
		}
		env[v.Name] = val
	}
	payload := map[string]any{"language": s.Language, "content": s.Content, "variables": env}
	spec := jobSpec{DeviceID: deviceID, Kind: "script", Name: s.Name, ScriptID: s.ID, RunAs: runAs, Timeout: s.Timeout, Payload: payload}
	if len(refs) > 0 {
		files, ferr := m.libraryJobFiles(ctx, deviceID, refs, runAs)
		if ferr != nil {
			if strict {
				return jobSpec{}, ferr
			}
			spec.FailWith = ferr.Message
		} else {
			payload["files"] = files
		}
	}
	return spec, nil
}

func validEnvName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for i, r := range n {
		if !(r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (i > 0 && r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- REST

const jobListCols = `j.id, j.device_id, j.kind, j.name, j.status, j.source, j.source_ref, j.script_id, j.run_as, j.created_at, j.not_before, j.sent_at,
	j.started_at, j.finished_at, j.exit_code, j.error, j.timeout_seconds,
	coalesce(d.display_name, d.hostname) as device_name, d.client_id,
	(select c.name from clients c where c.id = d.client_id) as client_name,
	(select u.name from users u where u.id = j.created_by) as created_by_name`

// GET /rmm/jobs
func (m *module) listJobs(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("j.device_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("d.client_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "script_id"); ok {
		add("j.script_id = ?", v)
	}
	if v := q.Get("status"); v == "active" {
		where = append(where, "j.status in ('queued','sent','running')")
	} else if v != "" {
		add("j.status = any(string_to_array(?, ','))", v)
	}
	if v := q.Get("kind"); v != "" {
		add("j.kind = any(string_to_array(?, ','))", v)
	}
	if v := q.Get("source"); v != "" {
		add("j.source = ?", v)
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(j.name ilike '%' || ? || '%' or d.hostname ilike '%' || ? || '%')", v)
	}
	where = append(where, access.FilterArgs(r, "d.client_id", &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), "select count(*) from jobs j join devices d on d.id = j.device_id where "+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), "select "+jobListCols+" from jobs j join devices d on d.id = j.device_id where "+cond+
		" order by j.id desc limit "+strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /rmm/jobs/{id}: includes output. Script source and variable values are omitted (variables may hold secrets).
func (m *module) getJob(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), "select "+jobListCols+`, j.output, j.result, j.note,
		case when j.kind in ('script') then j.payload - 'content' - 'variables' else j.payload end as payload
		from jobs j join devices d on d.id = j.device_id where j.id = $1`, id)
	if err != nil {
		return err
	}
	row["device_online"] = m.hub.online(row["device_id"].(int64))
	// Secret custom field values a script printed are masked, also while it runs and in jobs from before masking.
	if out, ok := row["output"].(string); ok && row["kind"] == "script" {
		if masked, changed, err := fields.MaskSecrets(r.Context(), m.a, row["device_id"].(int64), out); err == nil && changed {
			row["output"] = masked
		}
	}
	httpx.OK(w, row)
	return nil
}

// POST /rmm/jobs/{id}/cancel
func (m *module) cancelJob(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var deviceID, clientID int64
	var status, jobName, deviceName string
	err = m.a.DB.QueryRow(r.Context(), `select j.device_id, j.status, coalesce(nullif(j.name, ''), j.kind), d.client_id, coalesce(d.display_name, d.hostname)
		from jobs j join devices d on d.id = j.device_id where j.id = $1`, id).Scan(&deviceID, &status, &jobName, &clientID, &deviceName)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("job")
	}
	if err != nil {
		return err
	}
	switch status {
	case "queued":
		_, err = m.a.DB.Exec(r.Context(), `update jobs set status = 'canceled', finished_at = now(), error = 'canceled before it started' where id = $1 and status = 'queued'`, id)
	case "sent", "running":
		if !m.hub.sendTo(deviceID, map[string]any{"type": "cancel", "job_id": id}) {
			_, err = m.a.DB.Exec(r.Context(), `update jobs set status = 'canceled', finished_at = now(), error = 'canceled while the device was offline' where id = $1`, id)
		}
	default:
		return httpx.BadRequest("job has already finished")
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "cancel", "job", id, clientID, "Canceled "+jobName+" on "+deviceName)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// runRequest is the body for running a script or ad-hoc code on devices.
type runRequest struct {
	ScriptID  int64             `json:"script_id"`
	Language  string            `json:"language"` // ad-hoc
	Content   string            `json:"content"`  // ad-hoc
	Name      string            `json:"name"`
	RunAs     string            `json:"run_as"`
	Variables map[string]string `json:"variables"`
	// Files are an ad-hoc run's library file variables: name to library file ID as text (docs/api/rmm.md).
	Files   map[string]string `json:"files"`
	Timeout int               `json:"timeout_seconds"`
}

// buildRun turns a runRequest into a job for one device.
func (m *module) buildRun(ctx context.Context, in *runRequest, deviceID, userID int64) (jobSpec, error) {
	if in.RunAs != "" && in.RunAs != "system" && in.RunAs != "user" {
		return jobSpec{}, httpx.BadRequest("run_as must be system or user")
	}
	// Values from the technician never arrive sealed: only the server's own stored values are opened (review A2-07).
	if err := refuseSealedInput(in.Variables); err != nil {
		return jobSpec{}, err
	}
	var spec jobSpec
	if in.ScriptID > 0 {
		s, err := m.loadScript(ctx, in.ScriptID)
		if err != nil {
			return jobSpec{}, err
		}
		if spec, err = m.scriptJob(ctx, s, deviceID, in.Variables, in.RunAs, true); err != nil {
			return jobSpec{}, err
		}
	} else {
		if strings.TrimSpace(in.Content) == "" {
			return jobSpec{}, httpx.BadRequest("script_id or content is required")
		}
		if !map[string]bool{"powershell": true, "cmd": true, "bash": true, "python": true}[in.Language] {
			return jobSpec{}, httpx.BadRequest("language must be powershell, cmd, bash, or python")
		}
		// Ad-hoc code (a test run from the script editor) may pass variables, which reach it as environment variables.
		env := map[string]string{}
		if len(in.Variables) > 50 {
			return jobSpec{}, httpx.BadRequest("too many variables")
		}
		for k, v := range in.Variables {
			if !validEnvName(k) {
				return jobSpec{}, httpx.BadRequest("variable names use letters, digits, and underscores, and do not start with a digit")
			}
			if len(v) > 8192 {
				return jobSpec{}, httpx.BadRequest("variable " + k + " is too long")
			}
			if v == secretPlaceholder {
				v = "" // a stored secret's placeholder (a saved script's default) has no value behind it in ad hoc code
			}
			env[k] = v
		}
		payload := map[string]any{"language": in.Language, "content": in.Content, "variables": env}
		if len(in.Files) > 0 {
			refs := make([]libraryRef, 0, len(in.Files))
			for k, v := range in.Files {
				fid, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
				if !validEnvName(k) || err != nil || fid <= 0 {
					return jobSpec{}, httpx.BadRequest("files maps variable names to library file IDs")
				}
				if _, dup := env[k]; dup {
					return jobSpec{}, httpx.BadRequest("variable " + k + " is both a value and a library file")
				}
				refs = append(refs, libraryRef{Variable: k, FileID: fid})
			}
			slices.SortFunc(refs, func(a, b libraryRef) int { return strings.Compare(a.Variable, b.Variable) })
			runAs := in.RunAs
			if runAs == "" {
				runAs = "system"
			}
			files, ferr := m.libraryJobFiles(ctx, deviceID, refs, runAs)
			if ferr != nil {
				return jobSpec{}, ferr
			}
			payload["files"] = files
		}
		// Ad hoc code can print whatever it reads, so it gets secret custom field values only from a technician who may
		// reveal them anyway (review A2-33). Saved scripts get them as before.
		u := auth.From(ctx)
		spec = jobSpec{DeviceID: deviceID, Kind: "script", Name: nonEmpty(in.Name, "Ad-hoc "+in.Language+" script"), RunAs: in.RunAs,
			Payload: payload, NoFieldSecrets: u == nil || !u.Can("credentials.reveal")}
	}
	if in.Timeout >= 5 && in.Timeout <= 86400 {
		spec.Timeout = in.Timeout
	}
	spec.CreatedBy = userID
	return spec, nil
}

// POST /rmm/devices/{id}/run
func (m *module) runOnDevice(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in runRequest
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	dev, err := m.deviceBrief(r.Context(), id)
	if err != nil {
		return err
	}
	spec, err := m.buildRun(r.Context(), &in, id, auth.From(r.Context()).ID)
	if err != nil {
		return err
	}
	jobID, err := m.createJob(r.Context(), spec)
	if err != nil {
		return err
	}
	m.a.Audit(r, "run", "device", id, dev.ClientID, "Ran "+spec.Name+" on "+dev.Name)
	httpx.JSON(w, http.StatusCreated, map[string]any{"job_id": jobID, "online": m.hub.online(id)})
	return nil
}

type deviceBrief struct {
	ID, ClientID int64
	Name         string
	Approval     string
}

func (m *module) deviceBrief(ctx context.Context, id int64) (*deviceBrief, error) {
	d := &deviceBrief{ID: id}
	err := m.a.DB.QueryRow(ctx, `select client_id, coalesce(display_name, hostname), approval from devices where id = $1`, id).Scan(&d.ClientID, &d.Name, &d.Approval)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("device")
	}
	return d, err
}
