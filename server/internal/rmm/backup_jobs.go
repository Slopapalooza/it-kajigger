package rmm

// The jobs a backup product on a device has, so the monitor form can offer them as the job to watch.
//
// A report script lists them with one line per product:
//
//	KJ-BACKUP-JOBS {"product": "Veeam Backup & Replication", "jobs": [{"name": "Nightly", "type": "Backup", "scheduled": true}]}
//
// Every collection run sends it, and the latest list for a device and product replaces the one before. When the
// server has no list yet, the form asks the device: a list run is the source's report script with its results set
// aside (the monitor being set up does not exist yet, and they would otherwise land in Unmatched).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
)

var backupJobsLine = regexp.MustCompile(`(?m)^[ \t]*KJ-BACKUP-JOBS[ \t]+(\{[^\n]*\})[ \t\r]*$`)

// listRefPrefix starts the source_ref of a list run: "backup-list:<source key>".
const listRefPrefix = "backup-list:"

const maxBackupJobs = 500

type backupJob struct {
	Name      string `json:"name"`
	Type      string `json:"type,omitempty"`
	Scheduled *bool  `json:"scheduled,omitempty"`
}

type backupJobList struct {
	Product string      `json:"product"`
	Jobs    []backupJob `json:"jobs"`
}

// parseBackupJobLists reads a script's KJ-BACKUP-JOBS lines (at most 10; for one product, the last counts). Jobs are
// sorted by name, without blanks or repeats, at most 500.
func parseBackupJobLists(output string) (lists []backupJobList, problems []string) {
	at := map[string]int{}
	for _, m := range backupJobsLine.FindAllStringSubmatch(output, 10) {
		var l backupJobList
		if err := json.Unmarshal([]byte(m[1]), &l); err != nil {
			problems = append(problems, "a KJ-BACKUP-JOBS line is not valid: "+err.Error())
			continue
		}
		l.Product = strings.TrimSpace(l.Product)
		if l.Product == "" || utf8.RuneCountInString(l.Product) > 100 {
			problems = append(problems, "a KJ-BACKUP-JOBS line needs a product of at most 100 characters")
			continue
		}
		if s := sourceForProduct(l.Product); s != nil {
			l.Product = s.AgentProduct
		}
		seen := map[string]bool{}
		jobs := []backupJob{}
		for _, j := range l.Jobs {
			j.Name = strings.TrimSpace(j.Name)
			key := strings.ToLower(j.Name)
			if j.Name == "" || utf8.RuneCountInString(j.Name) > 200 || seen[key] {
				continue
			}
			seen[key] = true
			j.Type = trimRunes(strings.TrimSpace(j.Type), 80)
			if jobs = append(jobs, j); len(jobs) == maxBackupJobs {
				break
			}
		}
		sort.SliceStable(jobs, func(a, b int) bool { return strings.ToLower(jobs[a].Name) < strings.ToLower(jobs[b].Name) })
		l.Jobs = jobs
		if i, ok := at[strings.ToLower(l.Product)]; ok {
			lists[i] = l
			continue
		}
		at[strings.ToLower(l.Product)] = len(lists)
		lists = append(lists, l)
	}
	return lists, problems
}

// storeBackupJobLists keeps a finished script's job lists for its device and says what could not be stored.
func (m *module) storeBackupJobLists(ctx context.Context, deviceID int64, output string) []string {
	lists, problems := parseBackupJobLists(output)
	for _, l := range lists {
		raw, err := json.Marshal(l.Jobs)
		if err == nil {
			_, err = m.a.DB.Exec(ctx, `insert into backup_device_jobs(device_id, product, jobs, collected_at) values($1, $2, $3::text::jsonb, now())
				on conflict (device_id, product) do update set jobs = excluded.jobs, collected_at = excluded.collected_at`,
				deviceID, l.Product, string(raw))
		}
		if err != nil {
			problems = append(problems, "the job list for "+l.Product+" was not stored: "+err.Error())
		}
	}
	return problems
}

// backupJobsState is what the form shows about a device's jobs for a source: the list the server has, whether the
// device is being asked, and why the last time it was asked brought no list.
func (m *module) backupJobsState(ctx context.Context, deviceID int64, src *backupSource) (map[string]any, error) {
	var name string
	if err := m.a.DB.QueryRow(ctx, `select coalesce(display_name, hostname) from devices where id = $1`, deviceID).Scan(&name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, httpx.NotFound("device")
		}
		return nil, err
	}
	jobs := json.RawMessage("[]")
	var collected *time.Time
	err := m.a.DB.QueryRow(ctx, `select jobs, collected_at from backup_device_jobs where device_id = $1 and lower(product) = lower($2)`,
		deviceID, src.AgentProduct).Scan(&jobs, &collected)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	pending, problem := false, ""
	var status, output string
	var created time.Time
	var live bool
	err = m.a.DB.QueryRow(ctx, `select status, coalesce(output, ''), created_at,
			status in ('queued', 'sent', 'running') and (expires_at is null or expires_at > now())
		from jobs where device_id = $1 and source = 'system' and source_ref = $2 order by id desc limit 1`,
		deviceID, listRefPrefix+src.Key).Scan(&status, &output, &created, &live)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	case live:
		pending = true
	case status == "queued" || status == "sent":
		problem = name + " did not come online to answer."
	case collected == nil || collected.Before(created):
		problem = collectionProblem(status, output, nil)
	}
	return map[string]any{"device_id": deviceID, "device_name": name, "online": m.hub.online(deviceID), "source": src.Key,
		"jobs": jobs, "collected_at": collected, "pending": pending, "problem": problem}, nil
}

func listingSource(key string) (*backupSource, error) {
	src := backupSourceByKey[key]
	if src == nil || !src.ListsJobs || src.AgentScript == "" {
		return nil, httpx.BadRequest("this backup source cannot list its jobs")
	}
	return src, nil
}

// GET /rmm/devices/{id}/backup-jobs?source=: the jobs the device's backup product has, as last listed.
func (m *module) deviceBackupJobs(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	src, err := listingSource(r.URL.Query().Get("source"))
	if err != nil {
		return err
	}
	state, err := m.backupJobsState(r.Context(), id, src)
	if err != nil {
		return err
	}
	httpx.OK(w, state)
	return nil
}

// POST /rmm/devices/{id}/backup-jobs {source}: ask the device for its jobs now. One request at a time per device and
// source; a request waits up to 15 minutes for an offline device.
func (m *module) askDeviceBackupJobs(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Source string `json:"source"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	src, err := listingSource(in.Source)
	if err != nil {
		return err
	}
	ctx := r.Context()
	state, err := m.backupJobsState(ctx, id, src)
	if err != nil {
		return err
	}
	if state["pending"] == true {
		httpx.OK(w, state)
		return nil
	}
	spec, err := m.backupScriptJob(ctx, id, src)
	if err != nil {
		return err
	}
	spec.Source, spec.SourceRef, spec.ExpiresIn, spec.Name = "system", listRefPrefix+src.Key, 15*time.Minute, "List backup jobs: "+src.Name
	if _, err := m.createJob(ctx, spec); err != nil {
		return err
	}
	var clientID int64
	_ = m.a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, id).Scan(&clientID)
	m.a.Audit(r, "run", "device", id, clientID, "Asked "+state["device_name"].(string)+" for its "+src.Name+" jobs")
	if state, err = m.backupJobsState(ctx, id, src); err != nil {
		return err
	}
	httpx.OK(w, state)
	return nil
}
