package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/patching"
)

type missingPatch struct {
	UpdateID       string  `json:"update_id"`
	Kind           string  `json:"kind"`
	KB             string  `json:"kb"`
	Title          string  `json:"title"`
	Severity       string  `json:"severity"`
	Category       string  `json:"category"`
	SizeBytes      *int64  `json:"size_bytes"`
	ReleasedAt     *string `json:"released_at"`
	CurrentVersion string  `json:"current_version"`
	NewVersion     string  `json:"new_version"`
	RebootRequired bool    `json:"reboot_required"`
	// Optional is set when Windows Update offers the update only on request (a preview of the next cumulative
	// update, say). Agents older than the field leave it out.
	Optional bool `json:"optional"`
	// listedAt is since when the server knows the update on this device (zero: since this report).
	listedAt time.Time
}

// releasedSQL is the release date of a device's update p, or null when what an earlier server stored cannot be one.
const releasedSQL = `(case when p.released_at between '1980-01-01' and now() + interval '1 day' then p.released_at end)`

// decidePatch applies the approval rules (patch_rules.go), then the policy's settings (patch_categories.go), to a pending patch.
// rules are the rules for the device's policy, strongest first. It returns the new status ("pending" when a
// technician must decide or the update waits out its deferral) and who decided ("rule", "policy", or "").
func decidePatch(p *missingPatch, ep *effectivePolicy, rules []patchRule, managed map[string]bool) (string, string) {
	status, by, _ := decidePatchAt(p, ep, rules, managed, time.Now())
	return status, by
}

// decidePatchAt is decidePatch at the time now, and also returns, for an update that stays pending only because it
// waits out its deferral, when the deferral ends: from then on the policy or a rule approves it. Nil otherwise.
func decidePatchAt(p *missingPatch, ep *effectivePolicy, rules []patchRule, managed map[string]bool, now time.Time) (string, string, *time.Time) {
	if r := updateRuleFor(p, rules); r != nil {
		if r.Action == "approve" {
			return "approved", "rule", nil
		}
		return "rejected", "rule", nil
	}
	if p.Kind == "software" {
		tp := ep.Cfg.ThirdParty
		if !tp.Enabled {
			return "pending", "", nil
		}
		for _, ex := range tp.Exclude {
			if strings.EqualFold(ex, p.UpdateID) {
				return "rejected", "policy", nil
			}
		}
		// A package the policy pins to a version stays there: its upgrade waits for a technician in every mode.
		if follows, ok := managed[strings.ToLower(p.UpdateID)]; ok && !follows {
			return "pending", "", nil
		}
		switch tp.Mode {
		case "all":
			return "approved", "policy", nil
		case "managed":
			if managed[strings.ToLower(p.UpdateID)] {
				return "approved", "policy", nil
			}
		}
		return "pending", "", nil
	}
	// A policy that does not manage Windows updates approves nothing itself, but severity and category rules still
	// approve on its devices; only scheduled scans and installs stop. The rules still follow its deferral and the
	// optional updates it holds back.
	pc := ep.Cfg.Patching
	decision, by, days := "", "policy", pc.DeferDays
	if pc.Enabled {
		decision, _ = policyApproval(p, pc.Approvals)
	}
	if ok, d := broadRuleFor(p, rules, pc.Approvals, pc.DeferDays); ok {
		decision, by, days = "approve", "rule", d
	}
	switch decision {
	case "approve":
		// Still inside the deferral window: approved when it ends (approveWaitingPatches), or at a scan after that.
		if until := deferralEnd(p, days, now); until != nil {
			return "pending", "", until
		}
		return "approved", by, nil
	case "reject":
		return "rejected", "policy", nil
	}
	return "pending", "", nil
}

// refreshPatchSummary recounts the devices' patches by status into devices.patch_summary.
func refreshPatchSummary(ctx context.Context, db dbtx, deviceIDs []int64) error {
	if len(deviceIDs) == 0 {
		return nil
	}
	_, err := db.Exec(ctx, `update devices d set patch_summary = d.patch_summary || jsonb_build_object(
			'last_install_at', (select max(installed_at) from device_patches p where p.device_id = d.id and p.status = 'installed'),
			'pending', (select count(*) from device_patches p where p.device_id = d.id and p.status = 'pending'),
			'approved', (select count(*) from device_patches p where p.device_id = d.id and p.status = 'approved'),
			'failed', (select count(*) from device_patches p where p.device_id = d.id and p.status = 'failed'),
			'rejected', (select count(*) from device_patches p where p.device_id = d.id and p.status = 'rejected'))
		where d.id = any($1)`, deviceIDs)
	return err
}

const maxPatchReport = 5000

// patchScan says how far a device could look for one kind of update: an entry of "scans" in its report.
type patchScan struct {
	// State is "complete", "incomplete" (a source did not answer: what the report leaves out may still be missing), or
	// "absent" (software only: the device has no Chocolatey).
	State string `json:"state"`
	// Error is why the search was not complete, as a sentence without its period.
	Error string `json:"error,omitempty"`
	// NotFound are the installed packages that no source has (software only), by id. The search says nothing about
	// them, a complete one included: a source that is a web page for the moment gives no error, only no packages.
	NotFound []string `json:"not_found,omitempty"`
}

func (s *patchScan) complete() bool { return s != nil && s.State == "complete" }

// absent reports whether the device said that it has no Chocolatey. A Chocolatey that is there and not used, or a
// device that was told not to ask it, is an incomplete search instead.
func (s *patchScan) absent() bool { return s != nil && s.State == "absent" }

// notFound is NotFound in lower case, for the ids in device_patches; never nil.
func (s *patchScan) notFound() []string {
	out := []string{}
	if s != nil {
		for _, id := range s.NotFound {
			out = append(out, strings.ToLower(id))
		}
	}
	return out
}

// clean makes the entry fit to store: a state this server does not know is not a complete search. What was not found
// only matters while the report is taken in.
func (s *patchScan) clean() *patchScan {
	if s == nil {
		return &patchScan{State: "incomplete"}
	}
	if s.complete() {
		return &patchScan{State: "complete"}
	}
	out := &patchScan{State: "incomplete", Error: clipText(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s.Error), 1000)}
	if s.absent() {
		out.State = "absent"
	}
	return out
}

// lockPatchRules serializes patch reports (shared) against approval rule changes (exclusive) for the rest of tx.
func lockPatchRules(ctx context.Context, tx pgx.Tx, exclusive bool) error {
	fn := "pg_advisory_xact_lock_shared"
	if exclusive {
		fn = "pg_advisory_xact_lock"
	}
	_, err := tx.Exec(ctx, `select `+fn+`(hashtext('kajigger:patch-rules'))`)
	return err
}

func (m *module) ingestPatches(ctx context.Context, deviceID int64, data json.RawMessage) error {
	var in struct {
		ScannedAt *string `json:"scanned_at"`
		// Agents up to 0.1.43 do not say how far they could look.
		Scans *struct {
			OS       *patchScan `json:"os"`
			Software *patchScan `json:"software"`
		} `json:"scans"`
		// When Windows started, and which of the missing updates failed last time (update_failures.go).
		BootedAt  *string           `json:"booted_at"`
		Failures  []json.RawMessage `json:"failures"`
		Missing   []missingPatch    `json:"missing"`
		Installed []struct {
			UpdateID    string  `json:"update_id"`
			Kind        string  `json:"kind"`
			KB          string  `json:"kb"`
			Title       string  `json:"title"`
			InstalledAt *string `json:"installed_at"`
		} `json:"recently_installed"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	// A Windows Update scan lists a few hundred updates at most; anything beyond this is not a real report.
	if len(in.Missing) > maxPatchReport || len(in.Installed) > maxPatchReport {
		return fmt.Errorf("patch report lists %d missing and %d installed updates; the limit is %d each", len(in.Missing), len(in.Installed), maxPatchReport)
	}
	if in.Scans != nil && in.Scans.Software != nil && len(in.Scans.Software.NotFound) > maxPatchReport {
		return fmt.Errorf("patch report lists %d packages that were not found; the limit is %d", len(in.Scans.Software.NotFound), maxPatchReport)
	}
	// While the license or a source password cannot be read, devices do not get the sources they should ask, so what a
	// report says about third-party updates is not used: the ones listed stay as they are, whatever the agent's version
	// and however well its search went. That Chocolatey is not there is a fact about the device, and counts.
	if m.chocoProblem(ctx) != "" {
		in.Missing = slices.DeleteFunc(in.Missing, func(p missingPatch) bool { return p.Kind == "software" })
		if in.Scans != nil && in.Scans.Software.complete() {
			in.Scans.Software = &patchScan{State: "incomplete", Error: "The server could not read its Chocolatey settings, so the answer about third-party updates was not used"}
		}
	}
	if len(in.Failures) > maxPatchReport {
		return fmt.Errorf("patch report lists %d failed updates; the limit is %d", len(in.Failures), maxPatchReport)
	}
	in.ScannedAt = validTimestamp(in.ScannedAt)
	booted, failures := parseDeviceTime(in.BootedAt), readFailures(in.Failures)
	okSeverity := map[string]bool{"critical": true, "important": true, "moderate": true, "low": true}
	return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Rule changes wait for reports in progress, and a report started after a rule change reads the new rules:
		// otherwise a report could store "approved" for an update a rule saved meanwhile blocks.
		if err := lockPatchRules(ctx, tx, false); err != nil {
			return err
		}
		ep, err := m.resolvePolicy(ctx, deviceID)
		if err != nil {
			return err
		}
		rules, err := m.loadPatchRules(ctx, ep.policyIDs())
		if err != nil {
			return err
		}
		managed := managedPackages(ep)
		if err := knownSince(ctx, tx, deviceID, in.Missing); err != nil {
			return err
		}
		// A complete Windows Update search: what it does not list is not missing.
		osComplete := in.Scans == nil || in.Scans.OS.complete()
		stillListed := []string{}
		for _, p := range in.Missing {
			if p.Kind != "software" {
				stillListed = append(stillListed, p.UpdateID)
			}
		}
		if err := settleRestarts(ctx, tx, deviceID, booted, stillListed, osComplete, failures); err != nil {
			return err
		}
		osIDs, swIDs := []string{}, []string{}
		for i := range in.Missing {
			p := &in.Missing[i]
			if p.UpdateID == "" || p.Title == "" || len(p.UpdateID) > 200 {
				continue
			}
			p.Title = clipText(p.Title, 500)
			if p.Kind != "software" {
				p.Kind = "os"
			}
			if !okSeverity[p.Severity] {
				p.Severity = "unspecified"
			}
			if p.Kind == "os" {
				osIDs = append(osIDs, p.UpdateID)
			} else {
				swIDs = append(swIDs, p.UpdateID)
				p.Optional = false // only Windows Update has optional updates
			}
			status, by, waitUntil := decidePatchAt(p, ep, rules, managed, time.Now())
			// The update stays failed with the same version: it keeps its count of failed tries and its wait.
			const keepTries = `device_patches.status = 'failed' and device_patches.new_version is not distinct from excluded.new_version
				and not (excluded.decided_by = 'rule' and excluded.status = 'rejected')`
			// Installed, and the restart that finishes it is still to come: Windows may list it until then.
			const waits = `(device_patches.status = 'installed' and device_patches.await_restart and $17::timestamptz <= device_patches.result_at) is true`
			// Keep a technician's or earlier decision; only undecided (pending) rows take the new verdict, and with it
			// when the update approves itself (auto_approve_at, set only while it is pending). A block
			// rule is the exception: like applyPatchRule, it overrides an approval that has not installed yet.
			// A failed patch stays failed and keeps trying in the install windows (failedRetrySQL); a newer version of
			// a third-party update starts the count over.
			if _, err := tx.Exec(ctx, `insert into device_patches(device_id, update_id, kind, kb, title, severity, category, current_version, new_version,
					size_bytes, released_at, status, decided_by, reboot_required, optional, auto_approve_at)
				values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text::timestamptz,$12,nullif($13,''),$14,$15,$16)
				on conflict (device_id, kind, update_id) do update set title = excluded.title, severity = excluded.severity,
					category = excluded.category, current_version = excluded.current_version, new_version = excluded.new_version,
					released_at = case when device_patches.released_at between '1980-01-01' and now() + interval '1 day' then device_patches.released_at else excluded.released_at end,
					size_bytes = excluded.size_bytes, reboot_required = excluded.reboot_required, optional = excluded.optional, updated_at = now(),
					status = case when `+waits+` then device_patches.status
						when device_patches.status in ('pending','installed') then excluded.status
						when excluded.decided_by = 'rule' and excluded.status = 'rejected' and device_patches.status in ('approved','failed') then 'rejected'
						else device_patches.status end,
					decided_by = case when `+waits+` then device_patches.decided_by
						when device_patches.status in ('pending','installed') then excluded.decided_by
						when excluded.decided_by = 'rule' and excluded.status = 'rejected' and device_patches.status in ('approved','failed') then 'rule'
						else device_patches.decided_by end,
					failed_tries = case when `+keepTries+` then device_patches.failed_tries else 0 end,
					last_failed_at = case when `+keepTries+` then device_patches.last_failed_at end,
					retry_after = case when `+keepTries+` then device_patches.retry_after end,
					auto_approve_at = case when device_patches.status in ('pending','installed') and not `+waits+` then excluded.auto_approve_at end,
					installed_at = case when `+waits+` then device_patches.installed_at end`,
				deviceID, p.UpdateID, p.Kind, nz(p.KB), p.Title, p.Severity, nz(p.Category), nz(p.CurrentVersion), nz(p.NewVersion),
				p.SizeBytes, p.ReleasedAt, status, by, p.RebootRequired, p.Optional, waitUntil, booted); err != nil {
				return err
			}
		}
		for _, it := range in.Installed {
			if it.UpdateID == "" || len(it.UpdateID) > 200 {
				continue
			}
			it.Title = clipText(it.Title, 500)
			if it.Kind != "software" {
				it.Kind = "os"
			}
			// Windows' history keeps an install that did not survive its restart: one that failed after it, and is still
			// listed, stays failed.
			if _, err := tx.Exec(ctx, `insert into device_patches(device_id, update_id, kind, kb, title, status, installed_at)
				values($1,$2,$3,$4,$5,'installed',coalesce($6::text::timestamptz, now()))
				on conflict (device_id, kind, update_id) do update set status = 'installed', error = null, `+clearRetrySQL+`,
					installed_at = coalesce(device_patches.installed_at, excluded.installed_at), updated_at = now()
				where not (device_patches.status = 'failed' and device_patches.update_id = any($7) and device_patches.result_at >= excluded.installed_at) is true`,
				deviceID, it.UpdateID, it.Kind, nz(it.KB), nonEmpty(it.Title, it.UpdateID), validTimestamp(it.InstalledAt), osIDs); err != nil {
				return err
			}
		}
		if in.Failures != nil {
			if err := recordFailures(ctx, tx, deviceID, failures); err != nil {
				return err
			}
		}
		// Anything we were tracking that a complete search no longer lists was installed or superseded. A search that
		// did not reach its source says nothing about what it leaves out: those rows stay as they are.
		swComplete, swAbsent := false, false
		notFound := []string{}
		if in.Scans != nil {
			swComplete, swAbsent = in.Scans.Software.complete(), in.Scans.Software.absent()
			notFound = in.Scans.Software.notFound()
		}
		if osComplete {
			if err := passOnMissingSince(ctx, tx, deviceID, osIDs); err != nil {
				return err
			}
			if err := closeUnlistedPatches(ctx, tx, deviceID, "os", osIDs, nil); err != nil {
				return err
			}
		}
		if swComplete {
			if err := closeUnlistedPatches(ctx, tx, deviceID, "software", swIDs, notFound); err != nil {
				return err
			}
		}
		if swAbsent {
			err = dropPackageUpdates(ctx, tx, deviceID, swIDs)
		} else {
			// After a complete search only the packages no source has are left for this.
			err = closeInstalledPackages(ctx, tx, deviceID, swIDs)
		}
		if err != nil {
			return err
		}
		// last_scan_at and software_scan_at are the last complete searches, so the page and the reports can tell an old
		// list from a fresh one.
		var scans []byte
		if in.Scans != nil {
			if scans, err = json.Marshal(map[string]*patchScan{"os": in.Scans.OS.clean(), "software": in.Scans.Software.clean()}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `update devices set patch_summary = (patch_summary - 'scans')
				|| jsonb_strip_nulls(jsonb_build_object(
					'last_scan_at', case when $3 then coalesce($2::text::timestamptz, now()) end,
					'software_scan_at', case when $4 then coalesce($2::text::timestamptz, now()) end))
				|| case when $5::text is null then '{}'::jsonb else jsonb_build_object('scans', $5::text::jsonb) end
			where id = $1`, deviceID, in.ScannedAt, osComplete, swComplete, nullBytes(scans)); err != nil {
			return err
		}
		return refreshPatchSummary(ctx, tx, []int64{deviceID})
	})
}

// knownSince cleans the release dates of a report's updates. Those without one get the date stored earlier, or else
// when the device first listed the update.
func knownSince(ctx context.Context, tx pgx.Tx, deviceID int64, missing []missingPatch) error {
	undated := map[string][]*missingPatch{}
	ids := []string{}
	for i := range missing {
		p := &missing[i]
		if p.ReleasedAt = validTimestamp(p.ReleasedAt); p.ReleasedAt == nil && p.Kind != "software" {
			undated[p.UpdateID] = append(undated[p.UpdateID], p)
			ids = append(ids, p.UpdateID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `select p.update_id, `+releasedSQL+`, p.detected_at from device_patches p
		where p.device_id = $1 and p.kind = 'os' and p.update_id = any($2)`, deviceID, ids)
	if err != nil {
		return err
	}
	var id string
	var released *time.Time
	var listed time.Time
	_, err = pgx.ForEachRow(rows, []any{&id, &released, &listed}, func() error {
		for _, p := range undated[id] {
			if p.listedAt = listed; released != nil {
				p.listedAt = *released
			}
		}
		return nil
	})
	return err
}

// nullBytes is b as text, or nil for SQL null when there is none.
func nullBytes(b []byte) *string {
	if len(b) == 0 {
		return nil
	}
	s := string(b)
	return &s
}

// passOnMissingSince lets an update that replaced another count as missing since the device first lacked the replaced
// one. Windows Update lists only the newest monthly update, under a new id each time, so a device that never installs any
// would otherwise start over every month. An update was replaced when a complete search no longer lists it and the device
// did not say that it was installed. Its successor has the same title apart from numbers and dates; when no listed
// update has, the critical and important ones that are new in this report take over the date. Runs before
// closeUnlistedPatches, in the transaction that stored the report.
//
// Between two monthly updates Windows can list an optional preview in place of the first. Previews have no rating and do
// not count as missing, but one that replaced a counted update keeps its date (missing_since is before detected_at) and
// passes it on, also when a policy blocks optional updates. So "preview" does not count in the title either.
func passOnMissingSince(ctx context.Context, tx pgx.Tx, deviceID int64, listed []string) error {
	const (
		words = `regexp_replace(lower(p.title), 'preview|[^[:alpha:]]', '', 'g')`
		rated = `p.rated_severity in ('critical', 'important')`
	)
	_, err := tx.Exec(ctx, `with gone as (
			select p.missing_since, `+words+` as words from device_patches p
			where p.device_id = $1 and p.kind = 'os' and not (p.update_id = any($2)) and (`+patching.MissingSQL("p")+`
				or (p.status <> 'installed' and p.missing_since < p.detected_at and not `+rated+`))),
		here as (
			select p.id, p.detected_at = now() and `+rated+` as new, `+words+` as words from device_patches p
			where p.device_id = $1 and p.kind = 'os' and p.update_id = any($2))
		update device_patches p set missing_since = s.since
		from (select h.id, min(g.missing_since) as since from here h join gone g
				on g.words = h.words or (h.new and not exists (select 1 from here x where x.words = g.words))
			group by h.id) s
		where p.id = s.id and s.since < p.missing_since`, deviceID, listed)
	return err
}

// closeUnlistedPatches ends the tracking of a kind's updates that a complete search no longer lists: approved and
// failed ones were installed (or superseded), and an undecided or rejected one has nothing left to decide. The updates
// in unknown (ids in lower case) stay: the search could not look them up.
func closeUnlistedPatches(ctx context.Context, tx pgx.Tx, deviceID int64, kind string, listed, unknown []string) error {
	return closePatches(ctx, tx, deviceID, `kind = $2 and not (update_id = any($3)) and not (lower(update_id) = any(coalesce($4::text[], '{}')))`, kind, listed, unknown)
}

// dropPackageUpdates ends the third-party updates of a device without Chocolatey. Nothing can install them, so an
// approved one would fail in every install window and keep the device at "Needs attention". A rejection stays: it is a
// decision for the day Chocolatey is back.
func dropPackageUpdates(ctx context.Context, tx pgx.Tx, deviceID int64, listed []string) error {
	_, err := tx.Exec(ctx, `delete from device_patches where device_id = $1 and kind = 'software'
		and status in ('pending','approved','failed') and not (update_id = any($2))`, deviceID, listed)
	return err
}

// closePatches ends the tracking of the device's updates that cond selects (its arguments start at $2).
func closePatches(ctx context.Context, tx pgx.Tx, deviceID int64, cond string, args ...any) error {
	args = append([]any{deviceID}, args...)
	if _, err := tx.Exec(ctx, `update device_patches set status = 'installed', installed_at = coalesce(installed_at, now()), error = null, `+clearRetrySQL+`, updated_at = now()
		where device_id = $1 and status in ('approved','failed') and `+cond, args...); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `delete from device_patches where device_id = $1 and status in ('pending','rejected') and `+cond, args...)
	return err
}

// closeInstalledPackages is closeUnlistedPatches for third-party updates the report says nothing about: a source could
// not be reached, no source has the package, or the agent is too old to say (it sends the same empty list when nothing
// is outdated and when nothing answered). The software inventory, which is read on the device itself,
// then has to show that an unlisted update is done: the package has the new version, or it is gone. Without the
// second, the next install window would put a package back that someone removed ("choco upgrade" installs a package
// that is not there). Everything else stays as it is, a rejection too.
func closeInstalledPackages(ctx context.Context, tx pgx.Tx, deviceID int64, listed []string) error {
	installed := map[string]string{}
	rows, err := tx.Query(ctx, `select lower(package_id), coalesce(version, '') from device_software
		where device_id = $1 and source = 'choco' and package_id is not null`, deviceID)
	if err != nil {
		return err
	}
	var id, version string
	if _, err := pgx.ForEachRow(rows, []any{&id, &version}, func() error {
		installed[id] = version
		return nil
	}); err != nil {
		return err
	}
	// Chocolatey lists itself, so an inventory without a single package is one that could not read its list.
	if len(installed) == 0 {
		return nil
	}
	rows, err = tx.Query(ctx, `select id, lower(update_id), coalesce(new_version, '') from device_patches
		where device_id = $1 and kind = 'software' and status <> 'installed' and not (update_id = any($2))`, deviceID, listed)
	if err != nil {
		return err
	}
	var row int64
	var wanted string
	var done, gone []int64
	if _, err := pgx.ForEachRow(rows, []any{&row, &id, &wanted}, func() error {
		switch have, ok := installed[id]; {
		case !ok:
			gone = append(gone, row)
		case packageVersionReached(have, wanted):
			done = append(done, row)
		}
		return nil
	}); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `delete from device_patches where device_id = $1 and id = any($2)`, deviceID, gone); err != nil {
		return err
	}
	return closePatches(ctx, tx, deviceID, `id = any($2)`, done)
}

// packageVersionReached reports whether an installed package version is the wanted one or a later one. Versions are up
// to four numbers, then "-" and a name for a prerelease, then "+" and a build that does not count. Versions it cannot
// put in order are equal or not reached.
func packageVersionReached(have, want string) bool {
	split := func(v string) (nums [4]int, pre string, ok bool) {
		v, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(v)), "+")
		v, pre, _ = strings.Cut(v, "-")
		parts := strings.Split(v, ".")
		if len(parts) > len(nums) {
			return nums, pre, false
		}
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 {
				return nums, pre, false
			}
			nums[i] = n
		}
		return nums, pre, true
	}
	h, hPre, hOK := split(have)
	w, wPre, wOK := split(want)
	if !hOK || !wOK {
		return want != "" && strings.EqualFold(strings.TrimSpace(have), strings.TrimSpace(want))
	}
	if c := slices.Compare(h[:], w[:]); c != 0 {
		return c > 0
	}
	return hPre == "" || hPre == wPre
}

// rebootModes are the restart choices the agent understands (RebootMode in the agent's protocol).
var rebootModes = map[string]bool{"none": true, "if_required": true, "force": true}

const maxRebootDelay, maxRebootMessage = 10080, 512

// validReboot checks the keys a policy sets under patching.reboot. Only those keys: a child policy may override just
// one of them. The agent refuses a whole patch_install job whose reboot settings it cannot read, so a typo here would
// otherwise make every install on the policy fail.
func validReboot(rb map[string]any) error {
	if rb == nil {
		return nil
	}
	if v, ok := rb["mode"]; ok && v != nil {
		if s, _ := v.(string); !rebootModes[s] {
			return httpx.BadRequest("patching.reboot.mode must be none, if_required, or force")
		}
	}
	if v, ok := rb["delay_minutes"]; ok && v != nil {
		n, isNum := v.(float64)
		if !isNum || n != float64(int(n)) || n < 0 || n > maxRebootDelay {
			return httpx.BadRequest(fmt.Sprintf("patching.reboot.delay_minutes must be a whole number of minutes from 0 to %d", maxRebootDelay))
		}
	}
	if v, ok := rb["message"]; ok && v != nil {
		if s, isStr := v.(string); !isStr || utf8.RuneCountInString(s) > maxRebootMessage {
			return httpx.BadRequest(fmt.Sprintf("patching.reboot.message must be text of at most %d characters", maxRebootMessage))
		}
	}
	return nil
}

// rebootPayload is the reboot part of a patch_install job: the defaults with the policy's valid values on top. A
// partial setting keeps the default restart mode (the agent's own default for a missing mode is "none"), and a
// value stored before validation existed cannot break the job.
func rebootPayload(rb map[string]any) map[string]any {
	out := map[string]any{"mode": "if_required", "delay_minutes": 15}
	if s, _ := rb["mode"].(string); rebootModes[s] {
		out["mode"] = s
	}
	if n, ok := rb["delay_minutes"].(float64); ok && n == float64(int(n)) && n >= 0 && n <= maxRebootDelay {
		out["delay_minutes"] = int(n)
	}
	if s, ok := rb["message"].(string); ok && strings.TrimSpace(s) != "" {
		out["message"] = truncate(s, 4*maxRebootMessage)
	}
	return out
}

// installApproved queues installation of a device's approved patches. kinds chooses os, software, or both.
// A scheduled run (source "policy") also tries the failed patches again whose wait has passed (retry_after, set by
// failedRetrySQL); a technician's Install now installs only what is approved, as its button says.
// It returns the number of jobs created.
func (m *module) installApproved(ctx context.Context, deviceID int64, ep *effectivePolicy, source string, userID int64, osPatches, software bool, only []int64) (int, error) {
	rows, err := m.a.DB.Query(ctx, `select id, kind, update_id from device_patches
		where device_id = $1 and (status = 'approved' or ($3 and status = 'failed' and (retry_after is null or retry_after <= now())))
			and (cardinality($2::bigint[]) = 0 or id = any($2)) order by id`, deviceID, only, source == "policy")
	if err != nil {
		return 0, err
	}
	var osIDs, pkgs []string
	for rows.Next() {
		var id int64
		var kind, uid string
		if err := rows.Scan(&id, &kind, &uid); err != nil {
			rows.Close()
			return 0, err
		}
		if kind == "os" && osPatches {
			osIDs = append(osIDs, uid)
		} else if kind == "software" && software && validPackageID(uid) {
			pkgs = append(pkgs, uid)
		}
	}
	rows.Close()
	// One install of each kind at a time: an hourly install schedule, or a click on Install during a scheduled run,
	// must not start a second Windows Update or Chocolatey session beside the first (the agent runs jobs in
	// parallel). The patches stay approved, so the next window picks up anything the running install misses.
	busy := func(kind string) bool {
		var yes bool
		_ = m.a.DB.QueryRow(ctx, `select exists(select 1 from jobs where device_id = $1 and kind = $2 and status in ('queued','sent','running'))`,
			deviceID, kind).Scan(&yes)
		return yes
	}
	skipped := false
	if len(osIDs) > 0 {
		repair, err := m.activeRepair(ctx, deviceID)
		if err != nil {
			return 0, err
		}
		if repair != nil && len(pkgs) == 0 {
			return 0, httpx.Conflict("a repair for Windows updates is running on this device; install the updates when it is done")
		}
		if repair != nil || busy("patch_install") {
			osIDs, skipped = nil, true
		}
	}
	if len(pkgs) > 0 && busy("software_upgrade") {
		pkgs, skipped = nil, true
	}
	jobs := 0
	if len(osIDs) > 0 {
		if _, err := m.queueWindowsUpdates(ctx, deviceID, ep, source, userID, osIDs); err != nil {
			return jobs, err
		}
		jobs++
	}
	if len(pkgs) > 0 {
		if _, err := m.createJob(ctx, jobSpec{DeviceID: deviceID, Kind: "software_upgrade", Name: "Install " + plural(len(pkgs), "third-party update"),
			Source: source, SourceRef: "software_upgrade", CreatedBy: userID, Timeout: 2 * 3600,
			Payload: map[string]any{"packages": pkgs, "all": false}}); err != nil {
			return jobs, err
		}
		jobs++
	}
	if jobs == 0 && skipped {
		return 0, httpx.Conflict("an install is already queued or running on this device")
	}
	return jobs, nil
}

// queueWindowsUpdates queues the job that installs these Windows updates.
func (m *module) queueWindowsUpdates(ctx context.Context, deviceID int64, ep *effectivePolicy, source string, userID int64, ids []string) (int64, error) {
	reboot := rebootPayload(nil)
	if ep != nil {
		reboot = rebootPayload(ep.Cfg.Patching.Reboot)
	}
	return m.createJob(ctx, jobSpec{DeviceID: deviceID, Kind: "patch_install", Name: "Install " + plural(len(ids), "Windows update"),
		Source: source, SourceRef: "patch_install", CreatedBy: userID, Timeout: 4 * 3600,
		Payload: map[string]any{"update_ids": ids, "reboot": reboot}})
}

// applyPatchResults records per-update outcomes from a patch_install job.
func (m *module) applyPatchResults(ctx context.Context, deviceID int64, status string, jobErr *string, result json.RawMessage) {
	var res struct {
		Updates []struct {
			UpdateID       string  `json:"update_id"`
			Result         string  `json:"result"`
			HResult        any     `json:"hresult"`
			Code           string  `json:"code"` // HResult as 0xC19001E1; older agents leave it and ended_at out
			RebootRequired bool    `json:"reboot_required"`
			EndedAt        *string `json:"ended_at"`
		} `json:"updates"`
	}
	_ = json.Unmarshal(result, &res)
	failed := 0
	var reasons []string
	for _, u := range res.Updates {
		ended := parseDeviceTime(u.EndedAt)
		switch u.Result {
		case "installed":
			_, _ = m.a.DB.Exec(ctx, `update device_patches set status = 'installed', installed_at = now(), error = null, `+clearRetrySQL+`, `+clearFailureSQL+`,
					result_at = $3, await_restart = $4 and $3::timestamptz is not null, updated_at = now()
				where device_id = $1 and kind = 'os' and update_id = $2`, deviceID, u.UpdateID, ended, u.RebootRequired)
		case "failed", "not_found":
			failed++
			code := nonEmpty(updateCode(u.Code), updateCode(u.HResult))
			msg := installError(code)
			if u.Result == "not_found" {
				code, msg = "", notOfferedError
			}
			// An approved update, or a failed one a scheduled run tried again. The device's next report adds what it found.
			var title string
			if err := m.a.DB.QueryRow(ctx, `update device_patches set `+failedRetrySQL+`, error = $3, failure_code = nullif($4, ''), failure_evidence = null,
					failure_at = coalesce($5, now()), failure_times = coalesce(failure_times, 0) + 1, result_at = coalesce($5, result_at), await_restart = false, updated_at = now()
				where device_id = $1 and kind = 'os' and update_id = $2 and status in ('approved','failed') returning title`,
				deviceID, u.UpdateID, msg, code, ended).Scan(&title); err == nil {
				reasons = append(reasons, title+": "+msg)
			}
		}
	}
	if len(res.Updates) > 0 {
		sev := "success"
		if failed > 0 {
			sev = "warning"
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "patch.installed", Severity: sev,
			Message: clipText(strings.Join(append([]string{fmt.Sprintf("Windows updates: %d installed, %d failed", len(res.Updates)-failed, failed)}, reasons...), ". "), 1000)})
	}
	m.evalConditions(ctx, deviceID, nil)
}

// ---------------------------------------------------------------- REST

// GET /rmm/patches: per-device rows (device_id set) or one row per update across devices.
func (m *module) listPatches(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"d.approval = 'approved'"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	where = append(where, access.FilterArgs(r, "d.client_id", &args, false))
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("d.client_id = ?", v)
	}
	deviceID, perDevice := httpx.QInt64(r, "device_id")
	if perDevice {
		add("p.device_id = ?", deviceID)
	}
	if v := q.Get("kind"); v == "os" || v == "software" {
		add("p.kind = ?", v)
	}
	if v := q.Get("status"); v != "" {
		add("p.status = any(string_to_array(?, ','))", v)
	}
	if v := q.Get("severity"); v != "" {
		// As the update counts everywhere else: an unrated security update is found under important.
		add("p.rated_severity = any(string_to_array(?, ','))", v)
	}
	if v := q.Get("update_id"); v != "" {
		add("p.update_id = ?", v)
		perDevice = true
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(p.title ilike '%' || ? || '%' or p.kb ilike '%' || ? || '%' or p.update_id ilike '%' || ? || '%')", v)
	}
	cond := strings.Join(where, " and ")
	limit := " limit " + strconv.Itoa(httpx.QInt(r, "limit", 100, 1, 1000)) + " offset " + strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30))
	sevOrder := "case p.rated_severity when 'critical' then 0 when 'important' then 1 when 'moderate' then 2 when 'low' then 3 else 4 end"
	var total int64
	var items []map[string]any
	var err error
	if perDevice {
		if err = m.a.DB.QueryRow(r.Context(), "select count(*) from device_patches p join devices d on d.id = p.device_id where "+cond, args...).Scan(&total); err != nil {
			return err
		}
		items, err = m.a.QueryMaps(r.Context(), `select p.*, coalesce(d.display_name, d.hostname) as device_name, d.client_id, d.online as device_online,
				(select c.name from clients c where c.id = d.client_id) as client_name
			from device_patches p join devices d on d.id = p.device_id where `+cond+" order by "+sevOrder+", p.title, p.id"+limit, args...)
		if err == nil {
			err = m.addCauses(r.Context(), items)
		}
	} else {
		if err = m.a.DB.QueryRow(r.Context(), "select count(*) from (select 1 from device_patches p join devices d on d.id = p.device_id where "+cond+" group by p.kind, p.update_id) x", args...).Scan(&total); err != nil {
			return err
		}
		items, err = m.a.QueryMaps(r.Context(), `select p.kind, p.update_id, max(p.kb) as kb, max(p.title) as title,
				-- The highest severity any device reports (max() on the text would rank "unspecified" above "critical").
				(array['unspecified','low','moderate','important','critical'])[max(array_position(array['unspecified','low','moderate','important','critical'], p.severity))] as severity,
				(array['unspecified','low','moderate','important','critical'])[max(array_position(array['unspecified','low','moderate','important','critical'], p.rated_severity))] as rated_severity,
				max(p.category) as category, bool_or(p.optional) as optional, max(p.new_version) as new_version, max(p.released_at) as released_at,
				count(*) as devices,
				count(*) filter (where p.status = 'pending') as pending, count(*) filter (where p.status = 'approved') as approved,
				count(*) filter (where p.status = 'rejected') as rejected, count(*) filter (where p.status = 'installed') as installed,
				count(*) filter (where p.status = 'failed') as failed,
				-- Pending devices where the update approves itself when its deferral ends, and when that is.
				count(*) filter (where p.status = 'pending' and p.auto_approve_at is not null) as waiting,
				min(p.auto_approve_at) filter (where p.status = 'pending') as auto_approve_from,
				max(p.auto_approve_at) filter (where p.status = 'pending') as auto_approve_until
			from device_patches p join devices d on d.id = p.device_id where `+cond+`
			group by p.kind, p.update_id order by min(`+sevOrder+`), max(p.title)`+limit, args...)
		if err == nil {
			err = m.softwareUpdateIcons(r.Context(), cond, args, items)
		}
	}
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// softwareUpdateIcons adds icon_hash to the third-party updates of a fleet list: the icon of the installed program
// the update is for, as the devices that need it report it. Chocolatey's own package entries carry no icon, so the
// program is the one whose name starts with the update's title ("Zoom" for "Zoom Workplace (64-bit)"). cond and args
// are the list's filter, so only icons of devices the technician can see are used.
func (m *module) softwareUpdateIcons(ctx context.Context, cond string, args []any, items []map[string]any) error {
	var ids []string
	for _, it := range items {
		if it["kind"] == "software" {
			if id, ok := it["update_id"].(string); ok {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := m.a.DB.Query(ctx, `select p.update_id, mode() within group (order by s.icon_hash)
		from device_patches p join devices d on d.id = p.device_id join device_software s on s.device_id = p.device_id
		where `+cond+` and p.kind = 'software' and p.update_id = any($`+strconv.Itoa(len(args)+1)+`::text[]) and s.icon_hash is not null and s.source <> 'choco'
			and lower(s.name) like replace(replace(replace(lower(p.title), '\', '\\'), '%', '\%'), '_', '\_') || '%'
		group by p.update_id`, append(append([]any{}, args...), ids)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	icons := map[string]string{}
	for rows.Next() {
		var id, hash string
		if err := rows.Scan(&id, &hash); err != nil {
			return err
		}
		icons[id] = hash
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, it := range items {
		if id, ok := it["update_id"].(string); ok && it["kind"] == "software" && icons[id] != "" {
			it["icon_hash"] = icons[id]
		}
	}
	return nil
}

// POST /rmm/patches/decide: approve or reject patches.
// Body: {action: approve|reject|reset, ids: [device_patch ids]} for specific devices, or
// {action, update_id, kind, client_id?, rule?: {global, policy_ids, note}} for every device that needs that update
// (at one client when client_id is set). rule also saves an approval rule for the update (Auto approve or
// Blocked) so devices that need it later follow the decision.
func (m *module) decidePatches(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Action   string  `json:"action"`
		IDs      []int64 `json:"ids"`
		UpdateID string  `json:"update_id"`
		Kind     string  `json:"kind"`
		ClientID int64   `json:"client_id"`
		Rule     *struct {
			Global    bool    `json:"global"`
			PolicyIDs []int64 `json:"policy_ids"`
			Note      string  `json:"note"`
		} `json:"rule"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	status := map[string]string{"approve": "approved", "reject": "rejected", "reset": "pending"}[in.Action]
	if status == "" {
		return httpx.BadRequest("action must be approve, reject, or reset")
	}
	if in.Kind != "software" {
		in.Kind = "os"
	}
	u := auth.From(r.Context())
	ctx := r.Context()
	allowed := access.Clients(r)
	// Check the rule before deciding anything, so a bad scope changes nothing.
	var rule *ruleSpec
	if in.Rule != nil {
		if !u.Can("automation.edit") {
			return httpx.Forbidden("approval rules apply across clients; your role does not allow them")
		}
		if in.UpdateID == "" || in.Action == "reset" {
			return httpx.BadRequest("an approval rule needs update_id and an action of approve or reject")
		}
		s, err := m.ruleSpecFrom(ctx, in.Action, "update", in.UpdateID, in.Rule.Global, in.Rule.PolicyIDs, in.Rule.Note)
		if err != nil {
			return err
		}
		// Name the update the way the technician saw it in the list.
		if err := m.a.DB.QueryRow(ctx, `select coalesce(max(kb), ''), coalesce(max(title), '') from device_patches where update_id = $1 and kind = $2`,
			in.UpdateID, in.Kind).Scan(&s.KB, &s.Title); err != nil {
			return err
		}
		s.Kind = in.Kind
		rule = &s
	}
	var rows pgx.Rows
	var err error
	switch {
	case len(in.IDs) > 0:
		// A decision starts the failed tries over: Approve again on a failed update installs in the next window, without a wait.
		rows, err = m.a.DB.Query(ctx, `update device_patches set status = $1, decided_by = $2, error = null, `+clearRetrySQL+`, auto_approve_at = null, updated_at = now()
			where id = any($3) and status <> 'installed'
				and device_id in (select id from devices where $4::bigint[] is null or client_id = any($4)) returning device_id`, status, u.Name, in.IDs, allowed)
	case in.UpdateID != "":
		rows, err = m.a.DB.Query(ctx, `update device_patches p set status = $1, decided_by = $2, error = null, `+clearRetrySQL+`, auto_approve_at = null, updated_at = now()
			from devices d where d.id = p.device_id and p.update_id = $3 and p.kind = $4 and p.status <> 'installed' and ($5 = 0 or d.client_id = $5)
				and ($6::bigint[] is null or d.client_id = any($6))
			returning p.device_id`, status, u.Name, in.UpdateID, in.Kind, in.ClientID, allowed)
	default:
		return httpx.BadRequest("ids or update_id is required")
	}
	if err != nil {
		return err
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if err := refreshPatchSummary(ctx, m.a.DB, devices); err != nil {
		return err
	}
	n := int64(len(devices))
	m.a.Audit(r, in.Action, "patch", nonEmpty(in.UpdateID, fmt.Sprintf("%d patches", len(in.IDs))), in.ClientID, fmt.Sprintf("%s %d patch record(s)", in.Action, n))
	out := map[string]any{"ok": true, "updated": n}
	if rule != nil {
		id, applied, err := m.savePatchRuleNow(ctx, rule, u.ID)
		if err != nil {
			return err
		}
		m.a.Audit(r, "create", "patch_rule", id, 0, m.describeRule(ctx, *rule))
		out["rule_id"], out["rule_updated"] = id, applied
	}
	httpx.OK(w, out)
	return nil
}

// ---------------------------------------------------------------- managed software (Chocolatey)

// validPackageID accepts Chocolatey package ids: letters, digits, dot, dash, underscore, starting with a letter
// or digit, and never the keyword "all". It matches the agent's check (agent/crates/common/src/validate.rs), so
// an id the server accepts is not refused on the device.
func validPackageID(s string) bool {
	if s == "" || len(s) > 100 || strings.EqualFold(s, "all") {
		return false
	}
	if c := s[0]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	for _, r := range s {
		if !(r == '.' || r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

// enforceSoftware queues installs/uninstalls so the device matches its policy's managed package list.
// Each package is attempted at most once every 6 hours per device.
func (m *module) enforceSoftware(ctx context.Context, deviceID int64) {
	ep, err := m.cachedPolicy(ctx, deviceID)
	if err != nil || len(ep.Cfg.Software.Packages) == 0 {
		return
	}
	var maintenance bool
	if err := m.a.DB.QueryRow(ctx, `select coalesce(maintenance_until > now(), false) from devices where id = $1 and approval = 'approved'`, deviceID).Scan(&maintenance); err != nil || maintenance {
		return
	}
	rows, err := m.a.DB.Query(ctx, `select lower(package_id) from device_software where device_id = $1 and source = 'choco' and package_id is not null`, deviceID)
	if err != nil {
		return
	}
	installed := map[string]bool{}
	for rows.Next() {
		var p string
		if rows.Scan(&p) == nil {
			installed[p] = true
		}
	}
	rows.Close()
	for _, p := range ep.Cfg.Software.Packages {
		if p.Disabled || !validPackageID(p.Package) {
			continue
		}
		has := installed[strings.ToLower(p.Package)]
		var kind, verb string
		switch {
		case p.Action == "install" && !has:
			kind, verb = "software_install", "Install "
		case p.Action == "uninstall" && has:
			kind, verb = "software_uninstall", "Uninstall "
		default:
			continue
		}
		key := "sw:" + strings.ToLower(p.Package)
		var due bool
		if err := m.a.DB.QueryRow(ctx, `insert into schedule_state(device_id, item_key, last_run_at) values($1,$2,now())
			on conflict (device_id, item_key) do update set last_run_at = now() where schedule_state.last_run_at < now() - interval '6 hours'
			returning true`, deviceID, key).Scan(&due); err != nil {
			continue // attempted recently
		}
		payload := map[string]any{"package": p.Package}
		if p.Version != "" {
			payload["version"] = p.Version
		}
		_, _ = m.createJob(ctx, jobSpec{DeviceID: deviceID, Kind: kind, Name: verb + nonEmpty(p.Name, p.Package), Source: "policy",
			SourceRef: key, Timeout: 3600, Payload: payload})
	}
}
