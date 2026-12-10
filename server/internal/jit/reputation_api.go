package jit

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// VirusTotal settings and reputation endpoints (docs/jit-admin.md section 10, docs/api/jit.md).

func (m *module) vtView(r *http.Request) (map[string]any, error) {
	ctx := r.Context()
	s := defaultVTSettings()
	if _, err := m.a.GetSetting(ctx, vtSettingKey, &s); err != nil {
		return nil, err
	}
	var has bool
	_ = m.a.DB.QueryRow(ctx, `select value_enc is not null from settings where key = $1`, vtSecretKey).Scan(&has)
	var today, minute int
	if err := m.a.DB.QueryRow(ctx, `select count(*) filter (where at >= date_trunc('day', now() at time zone 'utc') at time zone 'utc'),
			count(*) filter (where at > now() - interval '1 minute') from jit_vt_calls where at > now() - interval '1 day'`).Scan(&today, &minute); err != nil {
		return nil, err
	}
	var lastErr *string
	var lastErrAt *time.Time
	var invalid bool
	if err := m.a.DB.QueryRow(ctx, `select last_error, last_error_at, key_invalid from jit_vt_state where id = 1`).Scan(&lastErr, &lastErrAt, &invalid); err != nil {
		return nil, err
	}
	return map[string]any{"enabled": s.Enabled, "has_api_key": has, "tier": s.Tier, "per_minute": s.PerMinute, "per_day": s.PerDay,
		"deny_at_malicious": s.DenyAtMalicious, "review_at_malicious": s.ReviewAtMalicious, "review_at_suspicious": s.ReviewAtSuspicious,
		"revoke_on_detection": s.RevokeOnDetection, "deny_on_reputation_unavailable": s.DenyOnReputationUnavailable,
		"usage": map[string]any{"today": today, "minute": minute, "last_error": lastErr, "last_error_at": lastErrAt, "key_invalid": invalid}}, nil
}

// GET /jit/virustotal [admin]
func (m *module) getVT(w http.ResponseWriter, r *http.Request) error {
	v, err := m.vtView(r)
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

// PUT /jit/virustotal [admin]: the settings, plus api_key (replaces it) or clear_api_key. The key is never returned.
func (m *module) putVT(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		VTSettings
		APIKey      *string `json:"api_key"`
		ClearAPIKey bool    `json:"clear_api_key"`
	}
	in.VTSettings = defaultVTSettings()
	ctx := r.Context()
	_, _ = m.a.GetSetting(ctx, vtSettingKey, &in.VTSettings) // fields left out keep their values
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if msg := in.validate(); msg != "" {
		return httpx.BadRequest(msg)
	}
	keyChanged := false
	if in.ClearAPIKey {
		if err := m.a.SetSecret(ctx, vtSecretKey, ""); err != nil {
			return err
		}
		keyChanged = true
	} else if in.APIKey != nil {
		key := strings.TrimSpace(*in.APIKey)
		if key == "" || len(key) > 200 || strings.IndexFunc(key, func(c rune) bool { return c > unicode.MaxASCII || !unicode.IsPrint(c) || c == ' ' }) >= 0 {
			// Never echo the value.
			return httpx.BadRequest("api_key is not a valid VirusTotal API key")
		}
		if err := m.a.SetSecret(ctx, vtSecretKey, key); err != nil {
			return err
		}
		keyChanged = true
	}
	if err := m.a.SetSetting(ctx, vtSettingKey, in.VTSettings); err != nil {
		return err
	}
	if keyChanged {
		_, _ = m.a.DB.Exec(ctx, `update jit_vt_state set key_invalid = false, invalid_alerted = false, backoff_until = null where id = 1`)
	}
	summary := "Changed the VirusTotal settings"
	switch {
	case in.ClearAPIKey:
		summary += " and removed the API key"
	case in.APIKey != nil:
		summary += " and replaced the API key"
	}
	m.a.Audit(r, "jit.virustotal", "settings", vtSettingKey, 0, summary)
	m.event(ctx, 0, 0, 0, "reputation.settings", techActor(auth.From(ctx)), map[string]any{"settings": in.VTSettings, "api_key_changed": keyChanged})
	// Thresholds decide which digests are hard denies in every bundle.
	if err := m.markDirty(0); err != nil {
		return err
	}
	return m.getVT(w, r)
}

// POST /jit/virustotal/test [admin]: looks up the EICAR test file; counts against the quota.
func (m *module) testVT(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	if err := humanTech(auth.From(ctx), false); err != nil {
		return err
	}
	if s, on := m.vtConfig(ctx); !on {
		msg := "VirusTotal lookups are off. Turn them on and enter an API key."
		if s.Enabled {
			msg = "VirusTotal lookups are on, but no API key is saved. Enter an API key and save."
		}
		httpx.OK(w, map[string]any{"ok": false, "message": msg})
		return nil
	}
	_, _ = m.a.DB.Exec(ctx, `update jit_vt_state set key_invalid = false where id = 1`) // a test retries a refused key
	rep := m.lookup(ctx, eicarSHA256, true, vtScope{Priority: true})
	m.a.Audit(r, "jit.virustotal_test", "settings", vtSettingKey, 0, "Tested the VirusTotal connection: "+rep.State)
	switch rep.State {
	case "found", "not_found":
		httpx.OK(w, map[string]any{"ok": true, "message": "VirusTotal accepted the key and answered the test lookup."})
	default:
		reason := "error"
		if rep.Reason != nil {
			reason = *rep.Reason
		}
		msg := map[string]string{"invalid_key": "VirusTotal refused the API key.", "rate_limited": "The lookup quota is used up for now; try again in a minute.",
			"timeout": "VirusTotal did not answer within 10 seconds."}[reason]
		httpx.OK(w, map[string]any{"ok": false, "message": nonEmpty(msg, "The lookup failed; see the last error.")})
	}
	return nil
}

// GET /jit/reputation/{sha256} [view]: the cached result, without a lookup.
func (m *module) getReputation(w http.ResponseWriter, r *http.Request) error {
	sum := strings.ToLower(chi.URLParam(r, "sha256"))
	if !isSHA256(sum) {
		return httpx.BadRequest("sha256 must be 64 hex characters")
	}
	ctx := r.Context()
	if _, on := m.vtConfig(ctx); !on {
		httpx.OK(w, newReputation(sum, "not_configured", ""))
		return nil
	}
	if rep, ok := m.cachedReputation(ctx, sum); ok {
		httpx.OK(w, rep)
		return nil
	}
	httpx.OK(w, newReputation(sum, "unavailable", "not_looked_up"))
	return nil
}

// POST /jit/requests/{id}/reputation/refresh [approve]: looks the request's digest up again now.
func (m *module) refreshReputation(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var sum string
	var clientID, deviceID int64
	if err := m.a.DB.QueryRow(ctx, `select sha256, client_id, device_id from jit_requests where id = $1`, id).Scan(&sum, &clientID, &deviceID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("request")
		}
		return err
	}
	if sum == "" {
		return httpx.BadRequest("this request names no file")
	}
	rep := m.lookup(ctx, sum, true, vtScope{ClientID: clientID, DeviceID: deviceID, UserID: auth.From(ctx).ID})
	if rep.State != "not_configured" {
		// lookup updated the evidence for found and not_found; record deferred states too.
		raw, _ := json.Marshal(rep)
		_, _ = m.a.DB.Exec(ctx, `update jit_requests set evidence = jsonb_set(evidence, '{reputation}', $2::text::jsonb), updated_at = now()
			where id = $1 and evidence <> '{}'::jsonb`, id, string(raw))
	}
	m.a.Audit(r, "jit.reputation_refresh", "jit_request", id, clientID, "Looked up the request's file on VirusTotal again: "+rep.State)
	httpx.OK(w, map[string]any{"request_id": id, "reputation": rep})
	return nil
}
