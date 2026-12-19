package jit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// QR technician sign-in (D10, design 12). The Credential Provider asks the broker for a challenge; the broker asks
// the server, which answers with a challenge id (the QR points at the portal page for it) and a 6-digit match code
// shown on the device. A technician opens the page, signs in normally, and approves by typing the match code the
// screen shows: the page never displays the code, so approving needs the screen, not just the link. The QR carries
// no secret and no authorization.

const qrMaxAttempts = 5

// qrStaleMessage is the portal's answer when a challenge can no longer be approved, as a full sentence per state.
func qrStaleMessage(state string) string {
	switch state {
	case "approved", "account_created", "credential_released", "signed_in":
		return "This sign-in request was already approved."
	case "denied":
		return "This sign-in request was denied."
	case "expired":
		return "This sign-in request has expired. Ask for a new code on the device."
	case "failed":
		return "This sign-in request failed. Ask for a new code on the device."
	case "canceled":
		return "This sign-in request was canceled on the device, or replaced by a new code. Use the code the device shows now."
	default:
		return "This sign-in request can no longer be approved."
	}
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func matchCodeHash(challengeID, code string) string {
	sum := sha256.Sum256([]byte("itkj-jit-match-v1\n" + challengeID + "\n" + code))
	return hex.EncodeToString(sum[:])
}

func newMatchCode() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", binary.BigEndian.Uint64(b[:])%1000000)
}

type loginChallengeBody struct {
	LocalChallengeID string `json:"local_challenge_id"`
	Surface          string `json:"surface"`
	SessionID        *int   `json:"session_id"`
}

func (m *module) onLoginChallenge(ctx context.Context, u *upCtx) error {
	var body loginChallengeBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return err
	}
	if !localIDRe.MatchString(body.LocalChallengeID) {
		return nil
	}
	if body.Surface != "logon" && body.Surface != "unlock" {
		m.sendChallengeState(u.DeviceID, body.LocalChallengeID, nil, "refused", "bad_request")
		return nil
	}
	if u.Pending || u.Broker.State != "approved" {
		m.sendChallengeState(u.DeviceID, body.LocalChallengeID, nil, "refused", "authentication_required")
		return nil
	}
	// The same challenge again (a resend): never a new code for it; an ended one is told again how it ended.
	var existing, existingState string
	if m.a.DB.QueryRow(ctx, `select id::text, state from jit_qr_challenges where device_id = $1 and local_challenge_id = $2`,
		u.DeviceID, body.LocalChallengeID).Scan(&existing, &existingState) == nil {
		switch existingState {
		case "denied", "failed", "canceled":
			m.sendChallengeState(u.DeviceID, body.LocalChallengeID, &existing, "denied", "policy_denied")
		case "expired":
			m.sendChallengeState(u.DeviceID, body.LocalChallengeID, &existing, "expired", "expired_grant")
		}
		return nil
	}
	d, err := m.loadDevice(ctx, u.DeviceID)
	if err != nil {
		return err
	}
	cfg, err := m.loadConfig(ctx, d)
	if err != nil {
		return err
	}
	why, code := "", ""
	switch {
	case !cfg.Settings.QRLogin:
		why, code = "QR sign-in is turned off", "policy_denied"
	case !rmmPolicyQR(ctx, d.ID):
		why, code = "the device's RMM policy does not turn on QR sign-in", "policy_denied"
	case u.Broker.updateRequired():
		why, code = refusedModuleText(u.Broker), "update_required"
	case !u.Broker.certified(wire.RouteTechnicianLogin):
		why, code = "the device does not offer QR sign-in", "enforcement_unavailable"
	case u.Broker.platformRefused() != "":
		why, code = u.Broker.platformRefused(), "enforcement_unavailable"
	case cfg.Halted:
		why, code = "admin access is halted", "halted"
	case d.ActiveThreats > 0:
		why, code = "a threat is active on the device", "malware_detected"
	case d.Approval != "approved" || d.Isolated:
		why, code = "the device is not in a state that allows sign-in", "policy_denied"
	}
	if why != "" {
		m.event(ctx, d.ID, d.ClientID, 0, "qr.refused", brokerActor, map[string]any{"local_challenge_id": body.LocalChallengeID, "why": why,
			"reason_code": code})
		m.sendChallengeState(d.ID, body.LocalChallengeID, nil, "refused", code)
		return nil
	}
	id := newUUID()
	matchCode := newMatchCode()
	expires := time.Now().Add(time.Duration(cfg.Settings.QRChallengeS) * time.Second).UTC()
	if _, err := m.a.DB.Exec(ctx, `insert into jit_qr_challenges(id, client_id, device_id, local_challenge_id, surface, session_id, match_code_hash,
			boot_id, expires_at) values($1::text::uuid, $2, $3, $4, $5, $6, $7, $8, $9) on conflict (device_id, local_challenge_id) do nothing`,
		id, d.ClientID, d.ID, body.LocalChallengeID, body.Surface, body.SessionID, matchCodeHash(id, matchCode), u.Env.BootID, expires); err != nil {
		return err
	}
	m.event(ctx, d.ID, d.ClientID, 0, "qr.challenge", brokerActor, map[string]any{"challenge_id": id, "surface": body.Surface,
		"session_id": body.SessionID, "expires_at": expires})
	m.send(d.ID, "login_challenge", map[string]any{"local_challenge_id": body.LocalChallengeID, "challenge_id": id,
		"qr_url": strings.TrimRight(m.a.PublicURL(), "/") + "/jit/qr/" + id, "match_code": matchCode, "expires_at": expires})
	return nil
}

// rmmPolicyQR reports whether the device's RMM policy turns on QR sign-in (the "jit.qr_login" key that installs the
// sign-in tile). The JIT setting qr_login (default on) can only turn it off again. Unknown policy fails closed; without
// the RMM bridge (tests) only the setting counts.
func rmmPolicyQR(ctx context.Context, deviceID int64) bool {
	h := getHooks()
	if h.PolicyJIT == nil {
		return true
	}
	p, err := h.PolicyJIT(ctx, deviceID)
	return err == nil && p.Enabled && p.QRLogin
}

// rmmPolicyNative says whether the device's RMM policy turns the native route on (jit.native_uac, D27; default off).
// The installer registers the elevation provider only then, so a native request or grant from a device whose policy
// does not turn it on is refused whatever the device reports. Unknown policy fails closed; without the RMM bridge
// (tests) only the device's certified route counts.
func rmmPolicyNative(ctx context.Context, deviceID int64) bool {
	h := getHooks()
	if h.PolicyJIT == nil {
		return true
	}
	p, err := h.PolicyJIT(ctx, deviceID)
	return err == nil && p.Enabled && p.NativeUAC
}

// sendChallengeState ends a sign-in challenge on the device (section 4.4 login_challenge_state): the tile shows it
// and the broker never creates an account after it. challengeID is nil when the server refused before making one.
func (m *module) sendChallengeState(deviceID int64, local string, challengeID *string, state, reasonCode string) {
	m.send(deviceID, "login_challenge_state", map[string]any{"local_challenge_id": local, "challenge_id": challengeID, "state": state,
		"reason_code": reasonCode})
}

type loginStateBody struct {
	LocalChallengeID string `json:"local_challenge_id"`
	ChallengeID      string `json:"challenge_id"`
	State            string `json:"state"`
	Account          *struct {
		SID  string `json:"sid"`
		Name string `json:"name"`
	} `json:"account"`
	Logon *struct {
		SessionID *int   `json:"session_id"`
		LogonID   string `json:"logon_id"`
	} `json:"logon"`
}

var loginStateRank = map[string]int{"approved": 0, "account_created": 1, "credential_released": 2, "signed_in": 3}

func (m *module) onLoginState(ctx context.Context, u *upCtx) error {
	var body loginStateBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return err
	}
	if !uuidRe.MatchString(body.ChallengeID) {
		return nil
	}
	var state string
	if err := m.a.DB.QueryRow(ctx, `select state from jit_qr_challenges where id = $1::text::uuid and device_id = $2`, body.ChallengeID, u.DeviceID).
		Scan(&state); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	next := ""
	switch body.State {
	case "account_created", "credential_released", "signed_in":
		if r, ok := loginStateRank[state]; ok && loginStateRank[body.State] > r {
			next = body.State
		}
	case "failed", "expired":
		if !slices.Contains([]string{"denied", "signed_in", "expired", "failed", "canceled"}, state) {
			next = body.State
		}
		// The broker reports "failed" only for a challenge it gave up: the tile canceled it, asked for a new code, or
		// closed. That is a cancellation; "failed" stays for challenges the server could not complete.
		if next == "failed" {
			next = "canceled"
		}
	}
	if next == "" {
		return nil
	}
	var account *string
	var accountData map[string]string // clipped, for the event too (review B-22)
	if body.Account != nil {
		accountData = map[string]string{"sid": clip(body.Account.SID, 100), "name": clip(body.Account.Name, 64)}
		b, _ := json.Marshal(accountData)
		s := string(b)
		account = &s
	}
	// Only from the state read above: an approval, denial, or failure that landed meanwhile stands.
	tag, err := m.a.DB.Exec(ctx, `update jit_qr_challenges set state = $2, account = coalesce($3::text::jsonb, account), updated_at = now()
		where id = $1::text::uuid and state = $4`, body.ChallengeID, next, account, state)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	// A challenge given up after approval: its login grant, if not yet redeemed, is taken back.
	if (next == "canceled" || next == "expired") && state == "approved" {
		if rows, err := m.a.DB.Query(ctx, `update jit_grants g set state = 'invalidated' from jit_decisions d
			where d.id = g.decision_id and d.challenge_id = $1::text::uuid and g.state = 'issued' returning g.id::text`, body.ChallengeID); err == nil {
			ids, _ := pgx.CollectRows(rows, pgx.RowTo[string])
			for _, g := range ids {
				m.send(u.DeviceID, "revoke", map[string]any{"scope": "grant", "id": g, "reason": "the sign-in was canceled", "urgent": true})
			}
		}
	}
	if next == "signed_in" && body.Logon != nil && body.Logon.SessionID != nil {
		_, _ = m.a.DB.Exec(ctx, `update jit_leases set session_id = $2 where grant_id in (select g.id from jit_grants g
			join jit_decisions d on d.id = g.decision_id where d.challenge_id = $1::text::uuid)`, body.ChallengeID, *body.Logon.SessionID)
	}
	m.event(ctx, u.DeviceID, u.ClientID, 0, "qr."+next, brokerActor, map[string]any{"challenge_id": body.ChallengeID, "account": accountData})
	return nil
}

// GET /jit/qr/{challenge_id}: what the approval page shows. Never the match code.
func (m *module) getQR(w http.ResponseWriter, r *http.Request) error {
	id := strings.ToLower(chi.URLParam(r, "challenge_id"))
	if !uuidRe.MatchString(id) {
		return httpx.NotFound("sign-in challenge")
	}
	ctx := r.Context()
	_, _ = m.a.DB.Exec(ctx, `update jit_qr_challenges set state = 'expired', updated_at = now() where id = $1::text::uuid and state = 'pending' and expires_at <= now()`, id)
	row, err := m.a.QueryMap(ctx, `select q.id::text as challenge_id, q.client_id, c.name as client_name, q.device_id,
			coalesce(d.display_name, d.hostname) as device_name, d.hostname, d.serial as asset, d.manufacturer, d.model, q.surface, q.state,
			q.expires_at, greatest(0, extract(epoch from q.expires_at - now()))::int as expires_in_s, q.created_at,
			6 as match_code_length, true as match_code_required, q.attempts, ($2 - q.attempts) as attempts_left
		from jit_qr_challenges q join devices d on d.id = q.device_id join clients c on c.id = q.client_id where q.id = $1::text::uuid`, id, qrMaxAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("sign-in challenge")
	}
	if err != nil {
		return err
	}
	s, _ := m.loadSettings(ctx, row["client_id"].(int64))
	row["default_minutes"], row["max_minutes"] = s.LoginDefaultS/60, s.LoginMaxS/60
	httpx.OK(w, row)
	return nil
}

// POST /jit/qr/{challenge_id}/approve {match_code, minutes}
func (m *module) approveQR(w http.ResponseWriter, r *http.Request) error {
	id := strings.ToLower(chi.URLParam(r, "challenge_id"))
	if !uuidRe.MatchString(id) {
		return httpx.NotFound("sign-in challenge")
	}
	var in struct {
		MatchCode string `json:"match_code"`
		Minutes   int    `json:"minutes"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.MatchCode = strings.TrimSpace(strings.ReplaceAll(in.MatchCode, " ", ""))
	ctx := r.Context()
	u := auth.From(ctx)
	if err := humanTech(u, true); err != nil {
		return err
	}
	if m.suspended(ctx, u.ID) {
		return httpx.Forbidden("you are suspended from admin access")
	}
	var decisionID, deviceID, clientID int64
	var surface, local string
	wrong, ended := false, ""
	takeover := false
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var state, hash string
		var attempts int
		var session *int
		var expires time.Time
		if err := tx.QueryRow(ctx, `select device_id, client_id, surface, local_challenge_id, state, match_code_hash, attempts, session_id, expires_at
			from jit_qr_challenges where id = $1::text::uuid for update`, id).
			Scan(&deviceID, &clientID, &surface, &local, &state, &hash, &attempts, &session, &expires); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.NotFound("sign-in challenge")
			}
			return err
		}
		if !u.ClientAllowed(clientID) {
			return httpx.Forbidden("you do not have access to this client")
		}
		if state != "pending" {
			return errConflict(qrStaleMessage(state), "stale_state")
		}
		if !time.Now().Before(expires) {
			_, _ = tx.Exec(ctx, `update jit_qr_challenges set state = 'expired', updated_at = now() where id = $1::text::uuid`, id)
			wrong, ended = true, "expired" // commit the expiry, then answer
			return nil
		}
		if len(in.MatchCode) != 6 || subtle.ConstantTimeCompare([]byte(matchCodeHash(id, in.MatchCode)), []byte(hash)) != 1 {
			attempts++
			next := "pending"
			if attempts >= qrMaxAttempts {
				next, ended = "failed", "denied"
			}
			_, err := tx.Exec(ctx, `update jit_qr_challenges set attempts = $2, state = $3, updated_at = now() where id = $1::text::uuid`, id, attempts, next)
			wrong = true
			return err
		}
		s, err := m.loadSettings(ctx, clientID)
		if err != nil {
			return err
		}
		minutes := in.Minutes
		if minutes == 0 {
			minutes = s.LoginDefaultS / 60
		}
		if surface == "logon" && (minutes < 1 || minutes*60 > s.LoginMaxS) {
			return httpx.BadRequest(fmt.Sprintf("minutes must be between 1 and %d", s.LoginMaxS/60))
		}
		var leaseID *int64
		if surface == "unlock" {
			var lid int64
			err := tx.QueryRow(ctx, `select id from jit_leases where device_id = $1 and kind = 'login' and state = 'active' and deadline > now()
				and ($2::int is null or session_id is null or session_id = $2) order by id desc limit 1`, deviceID, session).Scan(&lid)
			if errors.Is(err, pgx.ErrNoRows) {
				return errConflict("there is no active temporary sign-in to unlock on that session", "no_lease")
			}
			if err != nil {
				return err
			}
			// Only the technician the sign-in belongs to unlocks it; admin access security may take it over (audited).
			var owner *int64
			if err := tx.QueryRow(ctx, `select technician_id from jit_leases where id = $1`, lid).Scan(&owner); err != nil {
				return err
			}
			if owner == nil || *owner != u.ID {
				if !u.Can("jit.security") {
					return httpx.Forbidden("only the technician signed in on that session can unlock it")
				}
				takeover = true
			}
			leaseID = &lid
		}
		if _, err := tx.Exec(ctx, `update jit_qr_challenges set state = 'approved', approved_by = $2, approved_at = now(), minutes = $3,
			updated_at = now() where id = $1::text::uuid`, id, u.ID, minutes); err != nil {
			return err
		}
		kind := map[string]string{"logon": "login", "unlock": "unlock"}[surface]
		return tx.QueryRow(ctx, `insert into jit_decisions(client_id, device_id, kind, challenge_id, lease_id, actor_type, user_id, user_name, action, minutes)
			values($1, $2, $3, $4::text::uuid, $5, 'technician', $6, $7, 'approve', $8) returning id`,
			clientID, deviceID, kind, id, leaseID, u.ID, u.Name, minutes).Scan(&decisionID)
	})
	if err != nil {
		return err
	}
	if wrong {
		switch ended {
		case "expired":
			m.sendChallengeState(deviceID, local, &id, "expired", "expired_grant")
		case "denied":
			m.sendChallengeState(deviceID, local, &id, "denied", "authentication_required")
		}
		m.event(ctx, deviceID, clientID, 0, "qr.wrong_code", techActor(u), map[string]any{"challenge_id": id, "ended": ended})
		m.a.Audit(r, "jit.qr_wrong_code", "jit_qr_challenge", id, clientID, "Typed a wrong match code for a temporary sign-in")
		return &httpx.Error{Status: http.StatusUnprocessableEntity, Code: "match_code", Message: "the code does not match the one on the screen, or the request expired"}
	}
	m.event(ctx, deviceID, clientID, 0, "qr.approved", techActor(u), map[string]any{"challenge_id": id, "decision_id": decisionID, "surface": surface})
	refusalMsg := ""
	_, err = m.issuer.Issue(ctx, decisionID)
	m.auditIssued(r, "jit.qr_approve", "jit_qr_challenge", id, clientID, "Approved a temporary technician sign-in ("+surface+")",
		"Tried to approve a temporary technician sign-in ("+surface+")", err)
	if takeover && err == nil {
		m.a.Audit(r, "jit.qr_unlock_takeover", "jit_qr_challenge", id, clientID, "Unlocked another technician's temporary sign-in (admin access security)")
	}
	var ref *refusal
	switch {
	case errors.As(err, &ref):
		refusalMsg = ref.Message
		_, _ = m.a.DB.Exec(ctx, `update jit_qr_challenges set state = 'failed', updated_at = now() where id = $1::text::uuid and state = 'approved'`, id)
		m.sendChallengeState(deviceID, local, &id, "refused", ref.Code)
		if ref.adminOff {
			return errAdminAccessOff()
		}
	case err != nil:
		_, _ = m.a.DB.Exec(ctx, `update jit_qr_challenges set state = 'failed', updated_at = now() where id = $1::text::uuid and state = 'approved'`, id)
		m.sendChallengeState(deviceID, local, &id, "refused", "internal")
		return err
	}
	httpx.OK(w, map[string]any{"challenge_id": id, "state": map[bool]string{true: "failed", false: "approved"}[refusalMsg != ""],
		"grant_state": grantStateOf(refusalMsg), "grant_refusal": nilIfEmpty(refusalMsg)})
	return nil
}

// POST /jit/qr/{challenge_id}/deny
func (m *module) denyQR(w http.ResponseWriter, r *http.Request) error {
	id := strings.ToLower(chi.URLParam(r, "challenge_id"))
	if !uuidRe.MatchString(id) {
		return httpx.NotFound("sign-in challenge")
	}
	ctx := r.Context()
	if err := humanTech(auth.From(ctx), false); err != nil {
		return err
	}
	var deviceID, clientID int64
	var local string
	err := m.a.DB.QueryRow(ctx, `update jit_qr_challenges set state = 'denied', updated_at = now() where id = $1::text::uuid and state = 'pending'
		returning device_id, client_id, local_challenge_id`, id).Scan(&deviceID, &clientID, &local)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict("This sign-in request can no longer be denied: it is no longer waiting for approval.", "stale_state")
	}
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	m.a.Audit(r, "jit.qr_deny", "jit_qr_challenge", id, clientID, "Denied a temporary technician sign-in")
	m.event(ctx, deviceID, clientID, 0, "qr.denied", techActor(u), map[string]any{"challenge_id": id})
	m.sendChallengeState(deviceID, local, &id, "denied", "policy_denied")
	httpx.OK(w, map[string]any{"challenge_id": id, "state": "denied"})
	return nil
}
