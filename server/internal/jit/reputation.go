package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
)

// VirusTotal hash reputation (docs/jit-admin.md section 10). Optional: without an API key nothing leaves the server.
// With one, only the validated hex SHA-256 is sent, as GET /api/v3/files/{sha256} with the key in x-apikey. Never a
// file, name, path, signer, device, user, or customer. The key is sealed, write-only, and never logged.
//
// "not_found" means VirusTotal has never seen the file; it is not "clean". "found" with no detections is not "safe".

const (
	vtSettingKey  = "jit.virustotal"
	vtSecretKey   = "jit.virustotal.api_key"
	vtDefaultBase = "https://www.virustotal.com"
	vtReadLimit   = 1 << 20
	vtTimeout     = 10 * time.Second
	vtRequestWait = 5 * time.Second
	vtLockID      = int64(0x6a69745f76740001) // one server at a time takes from the quota

	// EICAR test file: what POST /jit/virustotal/test looks up.
	eicarSHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
)

// VTSettings are the administrator's VirusTotal settings (the API key is stored apart, sealed).
type VTSettings struct {
	Enabled                     bool   `json:"enabled"`
	Tier                        string `json:"tier"` // public | premium
	PerMinute                   int    `json:"per_minute"`
	PerDay                      int    `json:"per_day"`
	DenyAtMalicious             int    `json:"deny_at_malicious"`
	ReviewAtMalicious           int    `json:"review_at_malicious"`
	ReviewAtSuspicious          int    `json:"review_at_suspicious"`
	RevokeOnDetection           bool   `json:"revoke_on_detection"`
	DenyOnReputationUnavailable bool   `json:"deny_on_reputation_unavailable"`
}

func defaultVTSettings() VTSettings {
	return VTSettings{Enabled: true, Tier: "public", PerMinute: 4, PerDay: 500, DenyAtMalicious: 3, ReviewAtMalicious: 1,
		ReviewAtSuspicious: 1, RevokeOnDetection: true}
}

func (s *VTSettings) validate() string {
	switch {
	case s.Tier != "public" && s.Tier != "premium":
		return "tier must be public or premium"
	case s.PerMinute < 1 || s.PerMinute > 100000 || s.PerDay < 1 || s.PerDay > 100000000:
		return "per_minute and per_day must be positive"
	case s.DenyAtMalicious < 1 || s.DenyAtMalicious > 100 || s.ReviewAtMalicious < 1 || s.ReviewAtMalicious > 100 ||
		s.ReviewAtSuspicious < 1 || s.ReviewAtSuspicious > 100:
		return "thresholds must be between 1 and 100"
	}
	return ""
}

// Reputation is the evidence field "reputation" (section 10), kept beside scan and signature, never merged into them.
type Reputation struct {
	Source         string     `json:"source"`
	State          string     `json:"state"` // not_configured | pending | found | not_found | unavailable
	Reason         *string    `json:"reason"`
	Malicious      int        `json:"malicious"`
	Suspicious     int        `json:"suspicious"`
	Harmless       int        `json:"harmless"`
	Undetected     int        `json:"undetected"`
	LastAnalysisAt *time.Time `json:"last_analysis_at"`
	FetchedAt      *time.Time `json:"fetched_at"`
	Link           string     `json:"link"`
}

func newReputation(sum, state, reason string) Reputation {
	r := Reputation{Source: "virustotal", State: state, Link: "https://www.virustotal.com/gui/file/" + sum}
	if reason != "" {
		r.Reason = &reason
	}
	return r
}

// level is what a result means under the settings: "deny", "review", or "".
func (r *Reputation) level(s VTSettings) string {
	if r == nil || r.State != "found" {
		return ""
	}
	if r.Malicious >= s.DenyAtMalicious {
		return "deny"
	}
	if r.Malicious >= s.ReviewAtMalicious || r.Suspicious >= s.ReviewAtSuspicious {
		return "review"
	}
	return ""
}

// vtConfig returns the settings and whether lookups are on (enabled with a key).
func (m *module) vtConfig(ctx context.Context) (VTSettings, bool) {
	return vtConfigQ(ctx, m.a.DB)
}

// vtConfigQ is vtConfig read through q: the pool, or the transaction of a change whose bundle size is checked, so the
// check holds one connection only (review W1T3-N3). A setting that does not read leaves the defaults (lookups off).
func vtConfigQ(ctx context.Context, q configQuerier) (VTSettings, bool) {
	s := defaultVTSettings()
	var raw []byte
	if err := q.QueryRow(ctx, `select value from settings where key = $1`, vtSettingKey).Scan(&raw); err == nil && raw != nil {
		if json.Unmarshal(raw, &s) != nil {
			s = defaultVTSettings()
		}
	}
	if !s.Enabled {
		return s, false
	}
	var has bool
	_ = q.QueryRow(ctx, `select value_enc is not null from settings where key = $1`, vtSecretKey).Scan(&has)
	return s, has
}

// vtCall is one lookup's outcome.
type vtCall struct {
	State          string // found | not_found | unavailable
	Reason         string // rate_limited | invalid_key | error | timeout
	Stats          vtStats
	LastAnalysisAt *time.Time
	ErrText        string // for usage.last_error; never contains the key
}

type vtStats struct {
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Harmless   int `json:"harmless"`
	Undetected int `json:"undetected"`
	Timeout    int `json:"timeout"`
}

// vtHTTPClient never follows redirects: the key travels in a header that a redirect would carry elsewhere.
var vtHTTPClient = &http.Client{Timeout: vtTimeout, CheckRedirect: func(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}}

// vtBase is the API origin; tests point it at an httptest server.
var vtBase = vtDefaultBase

// fetchVT performs one lookup. sum must already be validated.
func fetchVT(ctx context.Context, key, sum string) vtCall {
	if !isSHA256(sum) {
		return vtCall{State: "unavailable", Reason: "error", ErrText: "invalid digest"}
	}
	ctx, cancel := context.WithTimeout(ctx, vtTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vtBase+"/api/v3/files/"+sum, nil)
	if err != nil {
		return vtCall{State: "unavailable", Reason: "error", ErrText: "could not build the request"}
	}
	req.Header.Set("x-apikey", key)
	req.Header.Set("Accept", "application/json")
	resp, err := vtHTTPClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Client.Timeout") {
			return vtCall{State: "unavailable", Reason: "timeout", ErrText: "VirusTotal did not answer within 10 seconds"}
		}
		return vtCall{State: "unavailable", Reason: "error", ErrText: "could not reach VirusTotal"}
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return vtCall{State: "not_found"}
	case http.StatusUnauthorized, http.StatusForbidden:
		return vtCall{State: "unavailable", Reason: "invalid_key", ErrText: fmt.Sprintf("VirusTotal refused the API key (HTTP %d)", resp.StatusCode)}
	case http.StatusTooManyRequests:
		return vtCall{State: "unavailable", Reason: "rate_limited", ErrText: "VirusTotal quota exceeded (HTTP 429)"}
	default:
		return vtCall{State: "unavailable", Reason: "error", ErrText: fmt.Sprintf("VirusTotal answered HTTP %d", resp.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, vtReadLimit+1))
	if err != nil || len(body) > vtReadLimit {
		return vtCall{State: "unavailable", Reason: "error", ErrText: "VirusTotal's answer was unreadable or too large"}
	}
	var doc struct {
		Data struct {
			Attributes struct {
				Stats            *vtStats `json:"last_analysis_stats"`
				LastAnalysisDate *int64   `json:"last_analysis_date"`
			} `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &doc) != nil || doc.Data.Attributes.Stats == nil {
		return vtCall{State: "unavailable", Reason: "error", ErrText: "VirusTotal's answer had no analysis"}
	}
	st := *doc.Data.Attributes.Stats
	for _, p := range []*int{&st.Malicious, &st.Suspicious, &st.Harmless, &st.Undetected, &st.Timeout} {
		*p = max(0, min(*p, 10000))
	}
	out := vtCall{State: "found", Stats: st}
	if d := doc.Data.Attributes.LastAnalysisDate; d != nil && *d > 0 {
		t := time.Unix(*d, 0).UTC()
		out.LastAnalysisAt = &t
	}
	return out
}

// vtScope says who a lookup is for. Request lookups count against sub-quotas of their client and device; Priority
// lookups (digests that published rules and catalog items name, and the connection test) have one slot per minute
// that requests cannot use.
type vtScope struct {
	ClientID, DeviceID int64
	UserID             int64 // a technician's own lookup (refresh): counts against a per-user daily cap
	Priority           bool
}

// vtUserDay is a technician's daily cap for lookups they ask for themselves.
func vtUserDay(s VTSettings) int { return max(10, s.PerDay/20) }

// Sub-quotas per day: a client may use a quarter of the day's lookups (at least 10), a device a twentieth (at least 5).
func vtClientDay(s VTSettings) int { return max(10, s.PerDay/4) }
func vtDeviceDay(s VTSettings) int { return max(5, s.PerDay/20) }

// reserveVT takes one lookup from the quota; false when the minute or the day is used up (for everyone, or for the
// lookup's client or device), or VirusTotal asked us to back off.
func (m *module) reserveVT(ctx context.Context, s VTSettings, scope vtScope) (bool, error) {
	ok := false
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, vtLockID); err != nil {
			return err
		}
		var backoff *time.Time
		if err := tx.QueryRow(ctx, `select backoff_until from jit_vt_state where id = 1`).Scan(&backoff); err != nil {
			return err
		}
		if backoff != nil && backoff.After(time.Now()) {
			return nil
		}
		var minute, day int
		if err := tx.QueryRow(ctx, `select count(*) filter (where at > now() - interval '1 minute'),
				count(*) filter (where at >= date_trunc('day', now() at time zone 'utc') at time zone 'utc')
			from jit_vt_calls where at > now() - interval '1 day'`).Scan(&minute, &day); err != nil {
			return err
		}
		if minute >= s.PerMinute || day >= s.PerDay {
			return nil
		}
		if !scope.Priority && s.PerMinute >= 2 && minute >= s.PerMinute-1 {
			return nil // the last slot of the minute stays for rule and catalog digests
		}
		if scope.UserID > 0 {
			var userDay int
			if err := tx.QueryRow(ctx, `select count(*) from jit_vt_calls where user_id = $1
				and at >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'`, scope.UserID).Scan(&userDay); err != nil {
				return err
			}
			if userDay >= vtUserDay(s) {
				return nil
			}
		}
		if scope.ClientID > 0 || scope.DeviceID > 0 {
			var clientDay, deviceDay int
			if err := tx.QueryRow(ctx, `select count(*) filter (where client_id = $1), count(*) filter (where device_id = $2)
				from jit_vt_calls where at >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'`, scope.ClientID, scope.DeviceID).
				Scan(&clientDay, &deviceDay); err != nil {
				return err
			}
			if (scope.ClientID > 0 && clientDay >= vtClientDay(s)) || (scope.DeviceID > 0 && deviceDay >= vtDeviceDay(s)) {
				return nil
			}
		}
		ok = true
		_, err := tx.Exec(ctx, `insert into jit_vt_calls(client_id, device_id, user_id) values(nullif($1, 0), nullif($2, 0), nullif($3, 0))`,
			scope.ClientID, scope.DeviceID, scope.UserID)
		return err
	})
	return ok, err
}

const repColumns = `state, reason, malicious, suspicious, harmless, undetected, last_analysis_at, fetched_at, expires_at`

func scanRep(row pgx.Row, sum string) (Reputation, time.Time, error) {
	r := newReputation(sum, "", "")
	var expires time.Time
	err := row.Scan(&r.State, &r.Reason, &r.Malicious, &r.Suspicious, &r.Harmless, &r.Undetected, &r.LastAnalysisAt, &r.FetchedAt, &expires)
	return r, expires, err
}

// cachedReputation returns the stored result for a digest without any lookup. ok is false when there is none.
func (m *module) cachedReputation(ctx context.Context, sum string) (Reputation, bool) {
	r, _, err := scanRep(m.a.DB.QueryRow(ctx, `select `+repColumns+` from jit_reputation where sha256 = $1`, sum), sum)
	return r, err == nil
}

// lookup returns the reputation of a digest, from the cache when it is fresh (unless force), otherwise from
// VirusTotal within the quota. It stores the result and applies what it means to requests, bundles, and leases.
func (m *module) lookup(ctx context.Context, sum string, force bool, scope vtScope) Reputation {
	if !isSHA256(sum) {
		return newReputation(sum, "unavailable", "error")
	}
	s, on := m.vtConfig(ctx)
	if !on {
		return newReputation(sum, "not_configured", "")
	}
	prev, expires, err := scanRep(m.a.DB.QueryRow(ctx, `select `+repColumns+` from jit_reputation where sha256 = $1`, sum), sum)
	hasPrev := err == nil
	if hasPrev && !force && expires.After(time.Now()) && (prev.State == "found" || prev.State == "not_found" || prev.State == "unavailable") {
		return prev // a failed lookup is not repeated for 5 minutes (section 10)
	}
	var invalid bool
	_ = m.a.DB.QueryRow(ctx, `select key_invalid from jit_vt_state where id = 1`).Scan(&invalid)
	if invalid {
		return m.storeUnavailable(ctx, sum, prev, hasPrev, "invalid_key", 5*time.Minute)
	}
	ok, err := m.reserveVT(ctx, s, scope)
	if err != nil {
		slog.Warn("jit reputation quota", "err", err)
		return m.storeUnavailable(ctx, sum, prev, hasPrev, "error", 5*time.Minute)
	}
	if !ok {
		return m.storeUnavailable(ctx, sum, prev, hasPrev, "rate_limited", 0)
	}
	key, err := m.a.GetSecret(ctx, vtSecretKey)
	if err != nil || key == "" {
		return m.storeUnavailable(ctx, sum, prev, hasPrev, "error", 5*time.Minute)
	}
	call := fetchVT(ctx, key, sum)
	key = ""
	switch call.State {
	case "found", "not_found":
		ttl := 24 * time.Hour
		if call.State == "not_found" {
			ttl = 6 * time.Hour
		}
		now := time.Now().UTC()
		r := newReputation(sum, call.State, "")
		r.Malicious, r.Suspicious, r.Harmless, r.Undetected = call.Stats.Malicious, call.Stats.Suspicious, call.Stats.Harmless, call.Stats.Undetected
		r.LastAnalysisAt, r.FetchedAt = call.LastAnalysisAt, &now
		if _, err := m.a.DB.Exec(ctx, `insert into jit_reputation(sha256, state, reason, malicious, suspicious, harmless, undetected, timeout,
				last_analysis_at, fetched_at, expires_at, wanted_at, updated_at)
			values($1, $2, null, $3, $4, $5, $6, $7, $8, $9, $10, null, now())
			on conflict (sha256) do update set state = excluded.state, reason = null, malicious = excluded.malicious,
				suspicious = excluded.suspicious, harmless = excluded.harmless, undetected = excluded.undetected, timeout = excluded.timeout,
				last_analysis_at = excluded.last_analysis_at, fetched_at = excluded.fetched_at, expires_at = excluded.expires_at,
				wanted_at = null, updated_at = now()`,
			sum, call.State, r.Malicious, r.Suspicious, r.Harmless, r.Undetected, call.Stats.Timeout, r.LastAnalysisAt, now, now.Add(ttl)); err != nil {
			slog.Warn("jit reputation store", "err", err)
		}
		_, _ = m.a.DB.Exec(ctx, `update jit_vt_state set key_invalid = false, invalid_alerted = false where id = 1 and key_invalid`)
		prevLevel := ""
		if hasPrev {
			prevLevel = prev.level(s)
		}
		m.applyReputation(ctx, sum, r, prevLevel, s)
		return r
	}
	m.vtError(ctx, call)
	backoff := 5 * time.Minute
	if call.Reason == "rate_limited" {
		backoff = 0
		_, _ = m.a.DB.Exec(ctx, `update jit_vt_state set backoff_until = date_trunc('minute', now()) + interval '1 minute' where id = 1`)
	}
	return m.storeUnavailable(ctx, sum, prev, hasPrev, call.Reason, backoff)
}

// storeUnavailable records a failed or deferred lookup. An earlier found/not_found result stays visible (the evidence
// shows its fetched_at); the digest is queued for the worker.
func (m *module) storeUnavailable(ctx context.Context, sum string, prev Reputation, hasPrev bool, reason string, retry time.Duration) Reputation {
	_, _ = m.a.DB.Exec(ctx, `insert into jit_reputation(sha256, state, reason, expires_at, wanted_at)
		values($1, 'unavailable', $2, now() + $3::int * interval '1 second', now())
		on conflict (sha256) do update set reason = excluded.reason, expires_at = excluded.expires_at,
			wanted_at = coalesce(jit_reputation.wanted_at, now()), updated_at = now(),
			state = case when jit_reputation.state in ('found', 'not_found') then jit_reputation.state else 'unavailable' end`,
		sum, reason, int(retry.Seconds()))
	if hasPrev && (prev.State == "found" || prev.State == "not_found") {
		return prev // the older answer, still the best evidence there is
	}
	return newReputation(sum, "unavailable", reason)
}

// vtError records the last error; an invalid key is alerted once until a lookup succeeds or the key is replaced.
func (m *module) vtError(ctx context.Context, call vtCall) {
	var alert bool
	err := m.a.DB.QueryRow(ctx, `with old as (select invalid_alerted from jit_vt_state where id = 1 for update)
		update jit_vt_state set last_error = $1, last_error_at = now(),
			key_invalid = key_invalid or $2, invalid_alerted = invalid_alerted or $2
		where id = 1 returning $2 and not (select invalid_alerted from old)`,
		call.ErrText, call.Reason == "invalid_key").Scan(&alert)
	if err != nil {
		slog.Warn("jit reputation state", "err", err)
		return
	}
	slog.Warn("jit reputation lookup failed", "reason", call.Reason, "detail", call.ErrText)
	if alert {
		m.event(ctx, 0, 0, 0, "reputation.key_invalid", systemActor, map[string]any{"detail": call.ErrText})
		m.a.LogActivity(ctx, app.Activity{Kind: "jit.virustotal_key_invalid", Severity: "error",
			Message: "VirusTotal refused the API key. Admin access reputation lookups are off until it is replaced."})
		m.notify(Notice{Severity: "major", Title: "VirusTotal API key refused",
			Message: "VirusTotal refused the API key used for admin access reputation lookups. Replace it under Administration › Settings › VirusTotal.",
			Link:    "/admin/settings?tab=virustotal"})
	}
}

// reputationForRequest looks a requested digest up, waiting at most vtRequestWait. A slower answer is stored and
// applied when it arrives (applyReputation updates the request's evidence).
func (m *module) reputationForRequest(ctx context.Context, sum string, clientID, deviceID int64) Reputation {
	if _, on := m.vtConfig(ctx); !on {
		return newReputation(sum, "not_configured", "")
	}
	done := make(chan Reputation, 1)
	go func() {
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), vtTimeout+5*time.Second)
		defer cancel()
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("jit reputation lookup panicked", "panic", rec)
			}
		}()
		done <- m.lookup(bg, sum, false, vtScope{ClientID: clientID, DeviceID: deviceID})
	}()
	select {
	case r := <-done:
		return r
	case <-time.After(vtRequestWait):
		return newReputation(sum, "pending", "")
	}
}

// applyReputation brings everything that depends on a digest's reputation up to date: the evidence of open requests,
// the queue flag, and, when the digest newly reaches the deny threshold, bundles, open requests, grants, and leases.
func (m *module) applyReputation(ctx context.Context, sum string, r Reputation, prevLevel string, s VTSettings) {
	raw, _ := json.Marshal(r)
	level := r.level(s)
	if _, err := m.a.DB.Exec(ctx, `update jit_requests set evidence = jsonb_set(evidence, '{reputation}', $2::text::jsonb), updated_at = now(),
			flags = case when $3 then array(select distinct unnest(array_append(flags, 'reputation_flagged'))) else flags end
		where sha256 = $1 and created_at > now() - interval '30 days' and evidence <> '{}'::jsonb`, sum, string(raw), level != ""); err != nil {
		slog.Warn("jit reputation evidence", "err", err)
	}
	if level == "review" {
		// A user-confirmation request would be approved without a technician: send it to support approval, and tell the
		// technicians. It leaves awaiting_confirmation here and nothing puts it back, so it is announced once.
		type moved struct {
			ID, DeviceID   int64
			Display, Asker string
		}
		var list []moved
		rows, err := m.a.DB.Query(ctx, `update jit_requests set state = 'awaiting_approval', version = version + 1, updated_at = now()
			where sha256 = $1 and state = 'awaiting_confirmation' returning id, device_id, display_name, requester_name`, sum)
		if err == nil {
			list, err = pgx.CollectRows(rows, pgx.RowToStructByPos[moved])
		}
		if err != nil {
			slog.Warn("jit reputation: send requests to support approval", "err", err)
		}
		for _, x := range list {
			m.sendRequestState(ctx, x.ID)
			d, err := m.loadDevice(ctx, x.DeviceID)
			if err != nil {
				slog.Warn("jit reputation: announce a request", "request", x.ID, "err", err)
				continue
			}
			m.announce(ctx, x.ID, d, x.Display, x.Asker, false)
		}
	}
	if level != "deny" || prevLevel == "deny" {
		return
	}
	m.event(ctx, 0, 0, 0, "reputation.malicious", systemActor, map[string]any{"sha256": sum, "malicious": r.Malicious, "suspicious": r.Suspicious})
	m.markBackground(0)
	m.denyDigest(ctx, sum, nil, "flagged as malicious by VirusTotal", s.RevokeOnDetection, true)
}

// reputationWorker retries deferred lookups (oldest first) and queues the daily refresh of digests that published
// automatic rules and catalog items name.
func (m *module) reputationWorker(ctx context.Context, daily bool) {
	s, on := m.vtConfig(ctx)
	if !on {
		return
	}
	if daily {
		// Task rules carry "sha256": null; only arrays are expanded.
		if _, err := m.a.DB.Exec(ctx, `with wanted as (
				select distinct x as sha256 from (
					select jsonb_array_elements_text(case when jsonb_typeof(v.body->'match'->'sha256') = 'array'
						then v.body->'match'->'sha256' else '[]'::jsonb end) as x from jit_rules r
						join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision
						where r.state <> 'archived' and v.action in ('auto_approve', 'user_confirm')
					union all select allowed->>'sha256' from jit_catalog_items where enabled and allowed ? 'sha256') d
				where x ~ '^[0-9a-f]{64}$')
			insert into jit_reputation(sha256, state, expires_at, wanted_at, priority) select sha256, 'pending', now(), now(), true from wanted
			on conflict (sha256) do update set wanted_at = coalesce(jit_reputation.wanted_at, now()), priority = true
				where jit_reputation.fetched_at is null or jit_reputation.fetched_at < now() - interval '24 hours'`); err != nil {
			slog.Warn("jit reputation daily refresh", "err", err)
		}
	}
	// Digests that rules and catalog items name first, then requests, oldest first.
	rows, err := m.a.DB.Query(ctx, `select sha256, priority from jit_reputation where wanted_at is not null and expires_at <= now()
		order by priority desc, wanted_at limit $1`, s.PerMinute)
	if err != nil {
		return
	}
	type queued struct {
		sum      string
		priority bool
	}
	var list []queued
	for rows.Next() {
		var q queued
		if rows.Scan(&q.sum, &q.priority) == nil {
			list = append(list, q)
		}
	}
	rows.Close()
	for _, q := range list {
		if r := m.lookup(ctx, q.sum, true, vtScope{Priority: q.priority}); r.State == "unavailable" && r.Reason != nil && *r.Reason == "rate_limited" {
			if q.priority {
				return // the quota is used up; the rest wait their turn
			}
		}
	}
	_, _ = m.a.DB.Exec(ctx, `delete from jit_vt_calls where at < now() - interval '2 days'`)
}

// lookupLater queues digests that a published rule or an enabled catalog item names, with priority, for the worker;
// nothing waits for them. Drafts are not looked up.
// priority puts them in the priority lane (rules a jit.publish holder put in force); otherwise the normal lane.
func (m *module) lookupLater(ctx context.Context, sums []string, priority bool) {
	if _, on := m.vtConfig(ctx); !on {
		return
	}
	var valid []string
	for _, s := range sums {
		if isSHA256(s) {
			valid = append(valid, s)
		}
	}
	if len(valid) == 0 {
		return
	}
	_, _ = m.a.DB.Exec(ctx, `insert into jit_reputation(sha256, state, expires_at, wanted_at, priority) select unnest($1::text[]), 'pending', now(), now(), $2
		on conflict (sha256) do update set wanted_at = coalesce(jit_reputation.wanted_at, now()), priority = jit_reputation.priority or $2
			where jit_reputation.fetched_at is null or jit_reputation.expires_at <= now()`, valid, priority)
	go func() {
		bg, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		m.safely("jit reputation", func() { m.reputationWorker(bg, false) })
	}()
}

// maliciousDigests returns those of sums whose cached result reaches the deny threshold.
func (m *module) maliciousDigests(ctx context.Context, sums []string) []string {
	s, on := m.vtConfig(ctx)
	if !on || len(sums) == 0 {
		return nil
	}
	rows, err := m.a.DB.Query(ctx, `select sha256 from jit_reputation where sha256 = any($1) and state = 'found' and malicious >= $2`, sums, s.DenyAtMalicious)
	if err != nil {
		return nil
	}
	out, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	return out
}
