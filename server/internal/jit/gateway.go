package jit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/jit/wire"
)

// Broker envelopes (section 4.3). The agent relays them unchanged as jit_up frames; the broker signs each with its
// own key, so the server knows the broker wrote it. Envelopes from a registered device are verified with its
// registered key (or the pending one after a key change); a register envelope from a new key is verified with the
// key it carries (trust on first use).

type envelope struct {
	V      int             `json:"v"`
	Seq    int64           `json:"seq"`
	Kind   string          `json:"kind"`
	At     string          `json:"at"`
	BootID string          `json:"boot_id"`
	Body   json.RawMessage `json:"body"`
}

// upCtx is one verified envelope and what it came from.
type upCtx struct {
	DeviceID int64
	ClientID int64
	Env      envelope
	Broker   *broker
	Pending  bool // signed with the pending (changed) key
}

// HandleUp processes one jit_up frame from an approved device. It never returns an error: a bad envelope is logged
// and dropped. Envelopes of one device arrive in order from its single connection.
func HandleUp(ctx context.Context, deviceID, clientID int64, frame []byte) {
	m := instance
	if m == nil {
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("jit envelope handler panicked", "device", deviceID, "panic", rec)
		}
	}()
	m.noteFrame(deviceID, time.Now())
	if err := m.handleUp(ctx, deviceID, clientID, frame); err != nil {
		slog.Warn("jit envelope refused", "device", deviceID, "err", err)
	}
}

// AgentFrame is called for every frame the server reads from a device's agent, whatever its type: the agent was there
// then (noteFrame), which is what the in-use alert counts (review W1T3d4c3-L1, L2).
func AgentFrame(deviceID int64) {
	if m := instance; m != nil {
		m.noteFrame(deviceID, time.Now())
	}
}

// AgentConnected is called when an approved agent that relays JIT frames connects: the device gets its key state,
// pins, policy, halt switch, and everything open again (onConnect).
func AgentConnected(deviceID int64) {
	m := instance
	if m == nil {
		return
	}
	m.noteConnected(deviceID, time.Now())
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		m.onConnect(ctx, deviceID)
	}()
}

// onConnect sends a device whose agent connected its key state and pins, and to an approved broker everything open
// again: the halt, what takes access away (resendTakebacks), key rotations, the policy, and what resendOpen sends. The
// agent empties its queue for the broker when it overflows and reconnects, relying on this to bring back what it threw
// away (review W4T3-L1), so nothing that takes access away may be left to a register.
func (m *module) onConnect(ctx context.Context, deviceID int64) {
	b, err := m.loadBroker(ctx, deviceID)
	if err != nil || b == nil {
		return
	}
	m.send(deviceID, "key_status", map[string]any{"state": b.State})
	if pins, err := m.pinsBody(ctx); err == nil {
		m.send(deviceID, "pins", pins)
	}
	if b.State != "approved" {
		// Take-backs still go out (review W1T3d-N4): the broker applies a revoke whatever its key status, and a broker
		// whose changed key is held is not stopped from running the leases it holds; only a revoked key closes them.
		// A technician's revoke of such a lease would otherwise not come back until the key is accepted.
		m.resendTakebacks(ctx, deviceID)
		return
	}
	if b.updateRequired() {
		// Issued nothing until it registers with proto 2 (D31), or as a release build (review B1): told to halt, and
		// revokes still reach it.
		m.send(deviceID, "halt", map[string]any{"on": true})
		if b.labRefused() {
			m.refuseLabBuild(ctx, deviceID, b)
		}
		m.resendTakebacks(ctx, deviceID)
		return
	}
	if d, err := m.loadDevice(ctx, deviceID); err == nil {
		if m.halted(ctx, d) { // the frame only turns halt on; the policy carries halt: false
			m.send(deviceID, "halt", map[string]any{"on": true})
		}
	}
	m.resendTakebacks(ctx, deviceID)
	m.sendRotations(ctx, deviceID)
	m.syncPolicy(ctx, deviceID, true)
	m.resendOpen(ctx, deviceID)
}

// resendTakebacks sends a broker again what takes access away and that it may have missed: the revokes of its leases,
// of its grants, and of the local approvals the server took back. It runs at every connect and register (review
// W4T3-L1), whatever the key's state (review W1T3d-N4), before the rotations, the policy, and what resendOpen sends (review W1T3-N5), so that when the agent's
// queue overflows it drops something that grants, not something that takes away. Every frame is idempotent on the
// broker.
func (m *module) resendTakebacks(ctx context.Context, deviceID int64) {
	m.resendRevocations(ctx, deviceID)
	m.resendGrantRevocations(ctx, deviceID)
	m.resendRequestRevocations(ctx, deviceID)
}

// resendOpen sends an approved broker again what it may have missed while it was not linked: every grant still
// waiting to be redeemed, the question about grants past redeem_by whose fate is unknown, and where its open approvals
// stand with their launch intents, in that order, after resendTakebacks and the policy. It runs when the agent
// connects and when the broker registers, which it does at every start (C4): a broker that restarted while the agent
// stayed connected gets them too. Every frame is idempotent on the broker.
func (m *module) resendOpen(ctx context.Context, deviceID int64) {
	m.resendGrants(ctx, deviceID)
	m.queryGrants(ctx, deviceID)
	m.resendDecisions(ctx, deviceID)
}

func (m *module) handleUp(ctx context.Context, deviceID, clientID int64, frame []byte) error {
	var outer struct {
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(frame, &outer); err != nil {
		return err
	}
	var s Signed
	dec := json.NewDecoder(bytes.NewReader(outer.Payload))
	if err := dec.Decode(&s); err != nil || s.KeyID == "" {
		return errors.New("payload is not a signed statement")
	}
	b, err := m.loadBroker(ctx, deviceID)
	if err != nil {
		return err
	}
	// The agent's connection keeps the client the device had when it connected. What a device moved to another client
	// since reports is recorded under its current client, never the one it left (contract section 6, "Device moves").
	if err := m.a.DB.QueryRow(ctx, `select client_id from devices where id = $1`, deviceID).Scan(&clientID); err != nil {
		return err
	}
	u := &upCtx{DeviceID: deviceID, ClientID: clientID, Broker: b}
	var statement []byte
	switch {
	case b != nil && s.KeyID == b.KeyID:
		if b.State == "revoked" {
			return errors.New("envelope from a revoked broker key")
		}
		statement, err = Verify(s, domainUp, b.PublicKey)
	case b != nil && b.PendingKeyID != "" && s.KeyID == b.PendingKeyID:
		u.Pending = true
		statement, err = Verify(s, domainUp, b.PendingKey)
	default:
		// A key the server does not know: only a register envelope signed by the key it carries.
		statement, err = verifyRegister(s)
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(statement, &u.Env); err != nil {
		return fmt.Errorf("envelope: %w", err)
	}
	u.Env.Body = app.StorableNumbers(u.Env.Body) // the gateway saw only the encoded statement
	if u.Env.V != 1 || u.Env.Seq <= 0 || u.Env.Kind == "" {
		return errors.New("envelope: bad version, seq, or kind")
	}
	u.Env.BootID = clip(u.Env.BootID, 128)
	if b == nil || (s.KeyID != b.KeyID && s.KeyID != b.PendingKeyID) {
		if u.Env.Kind != "register" {
			return errors.New("first envelope from a new key must be register")
		}
		// Registering a new key changes the broker record, writes an event, and raises an alert: it takes from the
		// device's register bucket like any register (review B-24).
		if !m.allowEnvelope(deviceID, "register") {
			return nil
		}
		return m.onRegister(ctx, u, s.KeyID)
	}
	// An ack means "everything up to here is stored", so envelopes are taken strictly in order: only the next seq is
	// processed. A repeat or older seq is acknowledged (with the highest stored) and ignored; a later one waits
	// unacknowledged, and the broker resends its outbox in order. A gap that never fills (a database restore lost
	// envelopes the broker was already told were stored) is skipped after gapGrace, with an event.
	col, prevCol := "highest_seq", int64(0)
	if u.Pending {
		col = "pending_highest_seq"
		prevCol = b.PendingSeq
	} else {
		prevCol = b.HighestSeq
	}
	// Every envelope of the approved broker, a repeat included, shows it is still sending what it queued (catchingUp).
	m.noteEnvelope(deviceID, time.Now())
	if u.Env.Seq <= prevCol {
		m.send(deviceID, "ack", map[string]any{"seq": prevCol})
		return nil
	}
	if u.Env.Seq > prevCol+1 && !m.gapExpired(deviceID, prevCol) {
		return nil
	}
	// Over the device's rate for this kind (review B-29): the record of work the server granted (overRateResent) is
	// neither stored nor acknowledged, so the broker resends it later; anything else is taken as seen, acknowledged, and
	// dropped below, so a kind a user of the device can drive cannot hold up the ordered stream behind it.
	allowed := m.allowEnvelope(deviceID, u.Env.Kind)
	if !allowed && overRateResent(u.Env.Kind, u.Env.Body) {
		return nil
	}
	tag, err := m.a.DB.Exec(ctx, `update jit_brokers set `+col+` = $2, last_envelope_at = now(),
		boot_id = case when $4 then boot_id else coalesce(nullif($5, ''), boot_id) end
		where device_id = $1 and `+col+` = $6 and (case when $4 then pending_key_id else key_id end) = $3`,
		deviceID, u.Env.Seq, s.KeyID, u.Pending, u.Env.BootID, prevCol)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return nil // another envelope of this device was stored meanwhile; the broker resends
	}
	if u.Env.Seq > prevCol+1 {
		m.event(ctx, deviceID, clientID, 0, "broker.seq_gap", systemActor, map[string]any{"after": prevCol, "next": u.Env.Seq})
	}
	m.mu.Lock()
	delete(m.gaps, deviceID)
	m.mu.Unlock()
	if !allowed {
		m.dropOverRate(ctx, u)
		m.send(deviceID, "ack", map[string]any{"seq": u.Env.Seq})
		return nil
	}
	if err := m.dispatchUp(ctx, u); err != nil {
		// Release the seq so the broker's resend is processed, and do not acknowledge.
		_, _ = m.a.DB.Exec(context.WithoutCancel(ctx), `update jit_brokers set `+col+` = $3 where device_id = $1 and `+col+` = $2`,
			deviceID, u.Env.Seq, prevCol)
		return fmt.Errorf("%s: %w", u.Env.Kind, err)
	}
	m.send(deviceID, "ack", map[string]any{"seq": u.Env.Seq})
	return nil
}

// gapGrace is how long a gap in a device's envelope sequence may stay open before the server skips it.
const gapGrace = 10 * time.Minute

// gapExpired notes a gap after seq highest and reports whether it has been open longer than gapGrace.
func (m *module) gapExpired(deviceID, highest int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gaps == nil {
		m.gaps = map[int64]gapNote{}
	}
	g, ok := m.gaps[deviceID]
	if !ok || g.after != highest {
		m.gaps[deviceID] = gapNote{after: highest, since: time.Now()}
		return false
	}
	return time.Since(g.since) > gapGrace
}

type gapNote struct {
	after int64
	since time.Time
}

// verifyRegister checks a register envelope from an unknown key against the key in its body.
func verifyRegister(s Signed) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s.Statement)
	if err != nil {
		return nil, errMalformed
	}
	var env struct {
		Kind string `json:"kind"`
		Body struct {
			PublicKey string `json:"public_key"`
		} `json:"body"`
	}
	if json.Unmarshal(raw, &env) != nil || env.Kind != "register" {
		return nil, errors.New("envelope from an unknown key that is not register")
	}
	pub, err := base64.StdEncoding.DecodeString(env.Body.PublicKey)
	if err != nil {
		return nil, errBadKey
	}
	return Verify(s, domainUp, pub)
}

func (m *module) dispatchUp(ctx context.Context, u *upCtx) error {
	// A changed key that nobody accepted yet may only register again and report state; everything else it sends is
	// acknowledged and dropped (a retire is also recorded as refused).
	if u.Pending && u.Env.Kind != "register" && u.Env.Kind != "state" && u.Env.Kind != "retire" {
		return nil
	}
	// A broker that needs an update (D31) is issued nothing, so it is read only where the answer ends something or
	// says why: its requests, attempts, and Technician Mode requests are refused with update_required, its lease reports
	// are revoked. Everything else it sends is acknowledged and dropped.
	if u.Broker.updateRequired() {
		switch u.Env.Kind {
		case "register", "state", "retire", "request", "lease", "techmode_request", "login_challenge", "event", wire.UpAttempt:
		default:
			return nil
		}
	}
	switch u.Env.Kind {
	case "register":
		return m.onRegister(ctx, u, "")
	case "state":
		return m.onState(ctx, u)
	case "retire":
		return m.onRetire(ctx, u)
	case "request":
		return m.onRequest(ctx, u)
	case "request_update":
		return m.onRequestUpdate(ctx, u)
	case "lease":
		return m.onLease(ctx, u)
	case "login_challenge":
		return m.onLoginChallenge(ctx, u)
	case "login_state":
		return m.onLoginState(ctx, u)
	case "techmode_request":
		return m.onTechmodeRequest(ctx, u)
	case "event":
		return m.onBrokerEvent(ctx, u)
	// Contract 2 (section 4.3): stubs until WS1.
	case wire.UpAttempt:
		return m.onAttempt(ctx, u)
	case wire.UpAttemptUpdate:
		return m.onAttemptUpdate(ctx, u)
	case wire.UpGrantState:
		return m.onGrantState(ctx, u)
	case wire.UpNativeAttempt:
		return m.onNativeAttempt(ctx, u)
	}
	slog.Info("jit envelope of unknown kind ignored", "device", u.DeviceID, "kind", clip(u.Env.Kind, 40))
	return nil
}

type registerBody struct {
	PublicKey     string          `json:"public_key"`
	BrokerVersion string          `json:"broker_version"`
	OS            brokerOS        `json:"os"`
	Proto         int             `json:"proto"` // D31: 2; any other value (or none) is a broker that needs an update
	Capabilities  json.RawMessage `json:"capabilities"`
	Pins          json.RawMessage `json:"pins"`
}

// heldCaps is the capability report a held key registered with, as it is kept until a technician accepts the key
// (pending_capabilities): canonical, as storeCapabilities stores it, and a marker that certifies nothing when it
// cannot be read.
func heldCaps(body registerBody) string {
	return string(canonicalCapabilities(sanitizeCapsRaw(body.Capabilities), body.OS))
}

// errRegisterRaced: the broker record's key changed between loading it and updating it.
var errRegisterRaced = errors.New("the broker key changed meanwhile")

// onRegister records a registration. newKeyID is set when the envelope came from a key the server did not know.
// After every register that was taken in, the revokes of the device's grants still within their validity are sent
// again (resendGrantRevocations): for an approved broker on contract 2 with the lease revokes, before the policy
// (resendTakebacks, review W1T3-N5); for any other, last.
func (m *module) onRegister(ctx context.Context, u *upCtx, newKeyID string) (err error) {
	takebacksSent := false
	defer func() {
		if err == nil && !takebacksSent {
			m.resendGrantRevocations(ctx, u.DeviceID)
		}
	}()
	var body registerBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(body.PublicKey)
	if err != nil || len(pub) != 32 {
		return errBadKey
	}
	body.BrokerVersion = clip(body.BrokerVersion, 64)
	body.OS.Build, body.OS.Arch = clip(body.OS.Build, 64), clip(body.OS.Arch, 32)
	if body.OS.ProductType != "workstation" && body.OS.ProductType != "server" && body.OS.ProductType != "domain_controller" {
		body.OS.ProductType = "unknown"
	}
	osRaw, _ := json.Marshal(body.OS)
	proto := 1 // stored for any contract but the server's: the broker needs an update (D31)
	if body.Proto == wire.Proto {
		proto = wire.Proto
	}
	pins := "{}"
	if len(body.Pins) > 0 && len(body.Pins) < 1024 && json.Valid(body.Pins) {
		pins = string(body.Pins)
	}
	b := u.Broker
	keyID := KeyID(pub)
	// A key trusted on first use is acknowledged here: handleUp only acknowledges envelopes from keys it knew.
	firstUse := b == nil
	// capsInTx: the register stored its capability report in its own transaction (review W1B1-N1); caps is what changed.
	var caps *capsStored
	capsInTx := false
	switch {
	case b == nil:
		// Trust on first use: the agent's authenticated connection vouches for the device.
		tag, err := m.a.DB.Exec(ctx, `insert into jit_brokers(device_id, public_key, key_id, state, highest_seq, boot_id, broker_version, os,
				pins, last_envelope_at, proto)
			values($1, $2, $3, 'approved', $4, nullif($5, ''), $6, $7::text::jsonb, $8::text::jsonb, now(), $9)
			on conflict (device_id) do nothing`,
			u.DeviceID, pub, keyID, u.Env.Seq, u.Env.BootID, body.BrokerVersion, string(osRaw), pins, proto)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("registration raced another; the broker will resend")
		}
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.registered", brokerActor, map[string]any{"key_id": keyID,
			"broker_version": body.BrokerVersion, "os": body.OS, "proto": proto})
	case newKeyID != "" && slices.Contains(b.RejectedKeyIDs, keyID):
		// A key a technician rejected: never pending again.
		return nil
	case newKeyID != "" && b.State == "retired" && b.FirstUseAfterRetire && policyAccess(ctx, u.DeviceID) == accessOn:
		// The module retired its key when the device's policy turned admin access off (contract 4.3). Now that the
		// policy turns it on again, the new installation is trusted on first use, like a new device: what the server
		// knew about the old installation (its state reports, acknowledged policy, key approval) goes with its key. A
		// retired record whose held key a technician rejected trusts nothing on first use (first_use_after_retire).
		// The policy is read before the update and is not part of this row: a flip in between is a known, narrow window.
		tag, err := m.a.DB.Exec(ctx, `update jit_brokers set public_key = $2, key_id = $3, state = 'approved', highest_seq = $4,
				boot_id = nullif($5, ''), broker_version = $6, os = $7::text::jsonb, pins = $8::text::jsonb,
				retired_at = null, first_use_after_retire = false, pending_public_key = null, pending_key_id = null, pending_highest_seq = 0, pending_proto = null,
				pending_capabilities = null, pending_since = null, key_approved_by = null, key_approved_at = null, `+markPolicySQL+`, policy_revision_acked = 0,
				policy_status = null, acked_settings = null, last_state = null, last_state_at = null, last_envelope_at = now(),
				registered_at = now(), updated_at = now(), proto = $10, capabilities = $11::text::jsonb
			where device_id = $1 and state = 'retired' and first_use_after_retire and key_id = $9`,
			u.DeviceID, pub, keyID, u.Env.Seq, u.Env.BootID, body.BrokerVersion, string(osRaw), pins, b.KeyID, proto,
			// Until the new installation's report is stored below, the record holds one that certifies nothing: the retired
			// installation's never speaks for the new key (review W1B1-N1, as approveKey does).
			string(canonicalCapabilities(nil, brokerOS{})))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errors.New("registration raced another; the broker will resend")
		}
		firstUse = true
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.registered", brokerActor, map[string]any{"key_id": keyID, "after_retire": true,
			"retired_key_id": b.KeyID, "broker_version": body.BrokerVersion, "os": body.OS, "proto": proto})
	case newKeyID != "":
		// A different key for a registered device: clone or reinstall. Held until a technician accepts it. A retired
		// record lands here too while the device's policy turns admin access off or is unknown, and after a technician
		// rejected a key held on it.
		// The held key's contract and capability report are kept with it: accepting the key adopts them (approveKey),
		// never the old record's (review B1: a lab build must not pass on a release build's report).
		if _, err := m.a.DB.Exec(ctx, `update jit_brokers set state = case when state = 'revoked' then 'revoked' else 'changed_pending' end,
				pending_public_key = $2, pending_key_id = $3, pending_highest_seq = $4, pending_since = now(), pending_proto = $5,
				pending_capabilities = $6::text::jsonb, updated_at = now()
			where device_id = $1`, u.DeviceID, pub, keyID, u.Env.Seq, proto, heldCaps(body)); err != nil {
			return err
		}
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.key_changed", brokerActor, map[string]any{"old_key_id": b.KeyID, "new_key_id": keyID,
			"broker_version": body.BrokerVersion})
		m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: "jit:key_changed", Kind: "jit", Severity: "major",
			Title: "Admin access module key changed",
			Message: "The JIT broker on this device presented a new key (reinstall or a copied installation). The device gets no admin " +
				"access grants until a technician with admin access security accepts the new key.", Notify: true})
		// Revoke what the old key was granted: a copy must not keep using it.
		m.send(u.DeviceID, "key_status", map[string]any{"state": "changed_pending"})
		if pinsBody, err := m.pinsBody(ctx); err == nil {
			m.send(u.DeviceID, "pins", pinsBody)
		}
		m.expireIssuedGrants(ctx, u.DeviceID, "broker key changed")
		m.resendTakebacks(ctx, u.DeviceID) // review W1T3d-N4, as at connect
		m.send(u.DeviceID, "ack", map[string]any{"seq": u.Env.Seq})
		return nil
	default:
		if !bytes.Equal(pub, keyFor(u)) {
			return errors.New("register body names a key other than the one that signed it")
		}
		if u.Pending {
			// The held key registering again: nothing that grants trust changes, but the contract and capability report
			// it registers with now are the ones accepting it adopts (reviews W1C-L1 and B1: an installation updated
			// while its key was held, or a key held before those columns existed, read once at its first register).
			// Keyed on the held key, so a key held since is not touched; only approveKey adopts the values.
			_, err := m.a.DB.Exec(ctx, `update jit_brokers set pending_proto = $3, pending_capabilities = $4::text::jsonb, updated_at = now()
				where device_id = $1 and pending_key_id = $2`, u.DeviceID, keyID, proto, heldCaps(body))
			if err == nil {
				m.resendTakebacks(ctx, u.DeviceID) // review W1T3d-N4, as at connect
			}
			return err
		}
		// The retired key registering again (an uninstall that kept the data folder, then a reinstall): the record
		// returns to approved (contract 4.3), and the policy status streak of the installation that retired goes with it
		// (review W1T2-N1), unless the broker still pins a server key that was retired meanwhile (no
		// approved broker held its retirement back): it could verify nothing the server signs, so its key is revoked,
		// as forceRetireKey does for brokers that still pin a force-retired key. The row is locked and its key checked
		// first: a register from an old key must not overwrite the record of a key trusted since.
		var wasRetired bool
		var stale []string
		err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			var state, keyID string
			if err := tx.QueryRow(ctx, `select state, key_id from jit_brokers where device_id = $1 for update`, u.DeviceID).Scan(&state, &keyID); err != nil {
				return err
			}
			if keyID != b.KeyID {
				return errRegisterRaced
			}
			next := state
			if state == "retired" {
				wasRetired = true
				// jit_keys is read without a lock: a key retireKeys retires right after this check is a known, narrow window.
				var err error
				if stale, err = m.stalePinnedKeys(ctx, tx, pins); err != nil {
					return err
				}
				next = "approved"
				if len(stale) > 0 {
					next = "revoked"
				}
			}
			tag, err := tx.Exec(ctx, `update jit_brokers set broker_version = $2, os = $3::text::jsonb,
					pins = $4::text::jsonb, updated_at = now(), `+markPolicySQL+`, state = $6,
					retired_at = case when $7 then null else retired_at end,
					first_use_after_retire = case when $7 then false else first_use_after_retire end, proto = $8,
					last_state = case when $7 then last_state - 'policy_status_since' - 'policy_status_alerted' else last_state end
				where device_id = $1 and key_id = $5`,
				u.DeviceID, body.BrokerVersion, string(osRaw), pins, b.KeyID, next, wasRetired && next == "approved", proto)
			if err == nil && tag.RowsAffected() == 0 {
				return errRegisterRaced
			}
			if err != nil || proto != wire.Proto {
				return err
			}
			// The new build's capability report in the same transaction (review W1B1-N1): nothing reads the new version
			// with the old build's report, so a lab build never reads as the release it replaced.
			caps, err = m.storeCapabilitiesTx(ctx, tx, u.DeviceID, sanitizeCapsRaw(body.Capabilities))
			capsInTx = err == nil
			return err
		})
		if errors.Is(err, errRegisterRaced) {
			return errors.New("the broker key changed while it registered; the broker will resend")
		}
		if err != nil {
			return err
		}
		switch {
		case wasRetired && len(stale) > 0:
			// The answer below carries key_status revoked; retired_at stays as it was.
			m.expireIssuedGrants(ctx, u.DeviceID, "server key retired")
			m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.key_revoked", systemActor, map[string]any{
				"reason": "still pinned a server key retired while the module was removed", "key_ids": stale, "broker_key_id": b.KeyID})
		case wasRetired:
			m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.unretired", brokerActor, map[string]any{"key_id": b.KeyID,
				"broker_version": body.BrokerVersion})
		}
	}
	if proto != wire.Proto {
		return m.registerUpdateRequired(ctx, u, body, keyID, firstUse)
	}
	// The capability report (revision, history, route alerts; capabilities.go): stored in the registration's own
	// transaction for the approved key, in its own otherwise. A report that cannot be read certifies nothing.
	if capsInTx {
		m.afterCapabilities(ctx, u.DeviceID, caps)
	} else if _, err := m.storeCapabilities(ctx, u.DeviceID, sanitizeCapsRaw(body.Capabilities)); err != nil {
		return err
	}
	nb, err := m.loadBroker(ctx, u.DeviceID)
	if err != nil || nb == nil {
		return err
	}
	if nb.labRefused() {
		return m.registerLabRefused(ctx, u, nb, firstUse)
	}
	if nb.labBuild() && (u.Broker == nil || !u.Broker.labBuild()) {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.lab_build_allowed", brokerActor, map[string]any{"matrix_rev": nb.Report.MatrixRev,
			"broker_version": body.BrokerVersion})
	}
	if u.Broker != nil && u.Broker.labBuild() {
		// It was a lab build: a release build replaced it, or this server allows lab builds now.
		m.resolveAlert(ctx, u.DeviceID, labAlertKey, "The admin access module is no longer a refused lab build")
	}
	if pinsBody, err := m.pinsBody(ctx); err == nil {
		m.send(u.DeviceID, "pins", pinsBody)
	} else {
		return err
	}
	m.send(u.DeviceID, "key_status", map[string]any{"state": nb.State})
	if nb.State == "approved" {
		if d, err := m.loadDevice(ctx, u.DeviceID); err == nil {
			if m.halted(ctx, d) {
				m.send(u.DeviceID, "halt", map[string]any{"on": true})
			}
		}
		m.resendTakebacks(ctx, u.DeviceID)
		takebacksSent = true
		m.sendRotations(ctx, u.DeviceID) // a broker still pinning a retiring key gets the rotation again
		m.syncPolicy(ctx, u.DeviceID, true)
		m.resendOpen(ctx, u.DeviceID)
	}
	if firstUse {
		m.send(u.DeviceID, "ack", map[string]any{"seq": u.Env.Seq})
	}
	return nil
}

// registerUpdateRequired finishes the register of a broker that did not register with proto 2 (D31). Its key is
// recorded as any broker's is, so the update keeps the device's identity, but it is issued nothing: no capability report
// is stored and no bundle, grant, or approval is sent. Its waiting requests and open approvals end with update_required,
// its grants are revoked, the leases the server holds open for it are asked to end (revokeLeasesForUpdate), and an
// approved one is told to halt (cleanup goes on; the first version 2 bundle after the update lifts the halt). What it
// still gets is unsigned (key status, halt, revokes, request states, and the server's pins at connect and at key
// acceptance), and one signed frame: a key rotation made while it pins the retiring key (review W1C-N1,
// sendRotations). The event is recorded when the broker registers so for the first time, after registering with
// proto 2, or with another version.
func (m *module) registerUpdateRequired(ctx context.Context, u *upCtx, body registerBody, keyID string, firstUse bool) error {
	nb, err := m.loadBroker(ctx, u.DeviceID)
	if err != nil || nb == nil {
		return err
	}
	if prev := u.Broker; firstUse || prev == nil || !prev.updateRequired() || prev.Version != body.BrokerVersion {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.update_required", brokerActor, map[string]any{"key_id": keyID,
			"broker_version": body.BrokerVersion, "proto": body.Proto})
	}
	m.endForUpdate(ctx, u.DeviceID)
	m.send(u.DeviceID, "key_status", map[string]any{"state": nb.State})
	if nb.State == "approved" {
		m.send(u.DeviceID, "halt", map[string]any{"on": true})
	}
	if firstUse {
		m.send(u.DeviceID, "ack", map[string]any{"seq": u.Env.Seq})
	}
	return nil
}

// registerLabRefused finishes the register of a lab certification build the server refuses (review B1): a broker
// built with the lab-certification feature, whose report says so (matrix_rev with "-lab"), while
// KAJIGGER_JIT_ALLOW_LAB_BROKERS is off. Its report was stored, so the device shows what it is, but it is treated as a
// broker that needs an update (registerUpdateRequired): no bundle, grant, or approval is sent, its waiting requests
// and open approvals end with update_required (on the wire: a release build replaces it), its grants are revoked, its
// leases are asked to end, and an approved one is told to halt. Each register raises the major alert
// jit:broker-lab-build again (raiseAlert keeps one open alert); the event broker.lab_build_refused is recorded when the
// device was not refused as a lab build before.
func (m *module) registerLabRefused(ctx context.Context, u *upCtx, nb *broker, firstUse bool) error {
	if prev := u.Broker; firstUse || prev == nil || !prev.labRefused() {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.lab_build_refused", brokerActor, map[string]any{"matrix_rev": nb.Report.MatrixRev,
			"broker_version": nb.Version})
	}
	m.refuseLabBuild(ctx, u.DeviceID, nb)
	m.send(u.DeviceID, "key_status", map[string]any{"state": nb.State})
	if nb.State == "approved" {
		m.send(u.DeviceID, "halt", map[string]any{"on": true})
	}
	if firstUse {
		m.send(u.DeviceID, "ack", map[string]any{"seq": u.Env.Seq})
	}
	return nil
}

// refuseLabBuild raises the lab build alert and ends what a refused lab build holds open (endForUpdate). It runs at
// every register of such a broker and at every connect, so a broker the server refuses since it last registered (the
// setting turned off and the server restarted) loses its approvals, grants, and leases when its agent reconnects.
func (m *module) refuseLabBuild(ctx context.Context, deviceID int64, b *broker) {
	m.raiseAlert(ctx, Alert{DeviceID: deviceID, Key: labAlertKey, Kind: "jit", Severity: "major",
		Title: "Lab build of the admin access module refused",
		Message: "The JIT broker on this device is a lab certification build (matrix_rev " + clip(b.Report.MatrixRev, 64) + "). This server " +
			"does not use lab builds: the device gets no admin access until a release build of the module is installed.", Notify: true})
	m.endForUpdate(ctx, deviceID)
}

func keyFor(u *upCtx) []byte {
	if u.Pending {
		return u.Broker.PendingKey
	}
	return u.Broker.PublicKey
}

type stateBody struct {
	PolicyRevision int64  `json:"policy_revision"`
	PolicyStatus   string `json:"policy_status"`
	Online         bool   `json:"online"`
	Halted         bool   `json:"halted"`
	Clock          struct {
		Wall             string `json:"wall"`
		MonotonicMS      int64  `json:"monotonic_ms"`
		RollbackDetected bool   `json:"rollback_detected"`
	} `json:"clock"`
	Leases     json.RawMessage `json:"leases"`
	Supervisor string          `json:"supervisor"`
	// PolicyRefusedRevision is the revision of an authentic newer bundle the broker refused, or null (delegation item
	// 103): until it takes a bundle of at least that revision it approves nothing on its own. Shown in last_state; the
	// policy status alert (C7) covers it.
	PolicyRefusedRevision *int64 `json:"policy_refused_revision"`
}

// supervisorStartingCap is how long the server accepts a supervisor reported `starting` in a row before it alerts as
// for `stopped`: longer than the broker's own grace (2 minutes), which a broker that keeps restarting starts again.
const supervisorStartingCap = 5 * time.Minute

// supervisorStartingMessage is the supervisor alert's text when the supervisor was reported starting too long.
const supervisorStartingMessage = "The admin access supervisor service has not started for several minutes, so temporary sign-ins cannot be closed if the broker fails."

// policyStatusCap is how long an approved broker may report a policy status other than ok before the server alerts
// (C7): long enough for a bundle on its way after a change or a register, short of the minute-by-minute resends.
const policyStatusCap = 2 * time.Minute

// policyAlertKey is the alert of a device whose broker does not hold its policy (C7).
const policyAlertKey = "jit:policy"

// policyStatusRe is a policy status the alert may quote: a reason code, never free text from the device.
var policyStatusRe = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)

// policyAlert is the alert for a device whose broker has reported its policy as not ok for more than policyStatusCap.
func policyAlert(deviceID int64, status string) Alert {
	if !policyStatusRe.MatchString(status) {
		status = "not ok"
	}
	return Alert{DeviceID: deviceID, Key: policyAlertKey, Kind: "jit", Severity: "major", Title: "Admin access policy not in force",
		Message: fmt.Sprintf("The admin access module on this device has reported its policy as %q for more than %d minutes, so it may "+
			"refuse grants and approves nothing automatically until it takes the policy the server sends. Check the device's Admin "+
			"access tab.", status, int(policyStatusCap.Minutes())), Notify: true, Data: map[string]any{"policy_status": status}}
}

// clockBehindCap is how far an approved broker's clock may be behind the server's before the server alerts and holds
// back the revision that would clear a clock rollback block (review B-32). The broker gives a policy issued more than
// this far ahead of its clock no offline age (docs/jit-admin.md D15).
const clockBehindCap = 5 * time.Minute

// clockBehindAlertKey is the alert of a device whose clock is far behind the server's.
const clockBehindAlertKey = "jit:clock_behind"

// clockBehindBy is how far the wall clock a state report carries is behind now. Judged only for a report sent online
// whose clock reads as RFC 3339; false otherwise.
func clockBehindBy(online bool, wall string, now time.Time) (time.Duration, bool) {
	if !online {
		return 0, false
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(wall))
	if err != nil {
		return 0, false
	}
	return now.Sub(t), true
}

// clockBehindAlert is the alert for a device whose clock is more than clockBehindCap behind the server's.
func clockBehindAlert(deviceID int64, behind time.Duration, rollback bool) Alert {
	msg := fmt.Sprintf("The clock of this device is %s behind the server's, so its admin access module approves nothing offline until "+
		"the clock is corrected.", roughDuration(behind))
	if rollback {
		msg += " Its clock also moved backward, which blocks new high-risk work; the server clears that block once the clock is right."
	}
	return Alert{DeviceID: deviceID, Key: clockBehindAlertKey, Kind: "jit", Severity: "moderate", Title: "Device clock behind the server's",
		Message: msg + " Check the device's time synchronization (or the firmware clock).", Notify: true,
		Data: map[string]any{"behind_s": int64(behind.Seconds()), "rollback_detected": rollback}}
}

// roughDuration says how long d is in whole minutes, hours, or days.
func roughDuration(d time.Duration) string {
	plural := func(n int64, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d < 90*time.Minute:
		return "about " + plural(max(1, int64(d.Round(time.Minute)/time.Minute)), "minute")
	case d < 48*time.Hour:
		return "about " + plural(int64(d.Round(time.Hour)/time.Hour), "hour")
	default:
		return "about " + plural(int64(d.Round(24*time.Hour)/(24*time.Hour)), "day")
	}
}

// startingSinceLayout writes `starting_since` in microseconds, as PostgreSQL reads it back.
const startingSinceLayout = "2006-01-02T15:04:05.000000Z07:00"

func (m *module) onState(ctx context.Context, u *upCtx) error {
	var body stateBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return err
	}
	body.PolicyStatus = clip(body.PolicyStatus, 64)
	// A broker sends its state, online, after what it queued while its agent was away: it has caught up (review
	// W1T3d4c3-N1). States queued while it was away say offline: the replay goes on (review W1AT-N2).
	m.noteState(u.DeviceID, body.Online)
	if body.Supervisor != "running" && body.Supervisor != "starting" && body.Supervisor != "stopped" {
		body.Supervisor = "unknown"
	}
	summary := map[string]any{"policy_revision": body.PolicyRevision, "policy_status": body.PolicyStatus, "online": body.Online,
		"halted": body.Halted, "clock": body.Clock, "supervisor": body.Supervisor, "at": clip(u.Env.At, 40), "boot_id": u.Env.BootID,
		"policy_refused_revision": body.PolicyRefusedRevision}
	// How long the approved broker has reported the supervisor starting in a row (`starting_since` in the summary,
	// dropped by any other report; reports from a pending key leave it as it is). checkSupervisorStarting alerts on it
	// too when the broker goes quiet.
	startingFor := time.Duration(0)
	if body.Supervisor == "starting" && !u.Pending {
		var prevSince *string
		var alerted bool
		err := m.a.DB.QueryRow(ctx, `select last_state->>'starting_since', coalesce(last_state->>'starting_alerted' = 'true', false)
			from jit_brokers where device_id = $1`, u.DeviceID).Scan(&prevSince, &alerted)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("jit: reading the supervisor's starting time", "device_id", u.DeviceID, "err", err)
		}
		since := time.Now().UTC()
		if prevSince != nil {
			if t, err := time.Parse(time.RFC3339Nano, *prevSince); err == nil && t.Before(since) {
				since = t
			}
		}
		summary["starting_since"] = since.Format(startingSinceLayout)
		if alerted {
			summary["starting_alerted"] = true
		}
		startingFor = time.Since(since)
	}
	// How long the approved broker has reported a policy status other than ok in a row (`policy_status_since`, dropped
	// by an ok report; reports from a pending key leave it as it is). checkPolicyStatus alerts on it too when the broker
	// goes quiet (C7).
	policyBadFor := time.Duration(0)
	if body.PolicyStatus != "ok" && !u.Pending && u.Broker.State == "approved" && !u.Broker.updateRequired() {
		var prevSince *string
		var alerted bool
		err := m.a.DB.QueryRow(ctx, `select last_state->>'policy_status_since', coalesce(last_state->>'policy_status_alerted' = 'true', false)
			from jit_brokers where device_id = $1`, u.DeviceID).Scan(&prevSince, &alerted)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("jit: reading when the policy status left ok", "device_id", u.DeviceID, "err", err)
		}
		since := time.Now().UTC()
		if prevSince != nil {
			if t, err := time.Parse(time.RFC3339Nano, *prevSince); err == nil && t.Before(since) {
				since = t
			}
		}
		summary["policy_status_since"] = since.Format(startingSinceLayout)
		if alerted {
			summary["policy_status_alerted"] = true
		}
		policyBadFor = time.Since(since)
	}
	if len(body.Leases) > 0 && len(body.Leases) < 32<<10 && json.Valid(body.Leases) {
		summary["leases"] = body.Leases
	}
	raw, _ := json.Marshal(summary)
	if u.Pending {
		// Shown on the device page; it changes nothing else (the approved broker's starting time and policy status
		// streak stay).
		_, err := m.a.DB.Exec(ctx, `update jit_brokers set last_state = $2::text::jsonb || jsonb_strip_nulls(jsonb_build_object(
				'starting_since', last_state->'starting_since', 'starting_alerted', last_state->'starting_alerted',
				'policy_status_since', last_state->'policy_status_since', 'policy_status_alerted', last_state->'policy_status_alerted'))
			where device_id = $1`, u.DeviceID, string(raw))
		return err
	}
	if u.Broker.updateRequired() {
		// It is sent no policy, so its policy status says nothing the update does not (D31).
		m.resolveAlert(ctx, u.DeviceID, policyAlertKey, "The admin access module needs an update; no policy is sent to it until then")
		// A broker that needs an update is issued nothing (D31): its report is shown on the device page and changes
		// nothing else (no acknowledged bundle, no presence), and an approved one that does not say it is halted is told
		// to halt again.
		_, err := m.a.DB.Exec(ctx, `update jit_brokers set last_state = $2::text::jsonb || jsonb_strip_nulls(jsonb_build_object(
				'starting_since', last_state->'starting_since', 'starting_alerted', last_state->'starting_alerted'))
			where device_id = $1`, u.DeviceID, string(raw))
		if err == nil && u.Broker.State == "approved" && !body.Halted {
			m.send(u.DeviceID, "halt", map[string]any{"on": true})
		}
		return err
	}
	// When the device holds the bundle sent last, its settings are what the device enforces: grants stay within them.
	var acked *string
	if body.PolicyRevision == u.Broker.RevisionSent && len(u.Broker.PolicyStatement) > 0 {
		var st struct {
			Settings json.RawMessage `json:"settings"`
		}
		if json.Unmarshal(u.Broker.PolicyStatement, &st) == nil && len(st.Settings) > 0 {
			v := string(st.Settings)
			acked = &v
		}
	}
	if _, err := m.a.DB.Exec(ctx, `update jit_brokers set last_state = $2::text::jsonb, last_state_at = now(), policy_revision_acked = $3,
			policy_status = $4, acked_settings = coalesce($5::text::jsonb, acked_settings), updated_at = now() where device_id = $1`,
		u.DeviceID, string(raw), body.PolicyRevision, body.PolicyStatus, acked); err != nil {
		return err
	}
	// Presence returns: broad leases may be used again.
	_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set presence_lost_at = null where device_id = $1 and state <> 'ended' and presence_lost_at is not null`, u.DeviceID)
	_, _ = m.a.DB.Exec(ctx, `update jit_leases set presence_lost_at = null where device_id = $1 and presence_lost_at is not null and state in ('starting', 'active')`, u.DeviceID)
	m.resolveAlert(ctx, u.DeviceID, "jit:presence", "The device reports again")
	rollback := body.Clock.RollbackDetected && u.Broker.State == "approved"
	if body.Clock.RollbackDetected {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.clock_rollback", brokerActor, map[string]any{"wall": clip(body.Clock.Wall, 40)})
	}
	// A device clock far behind the server's (review B-32): an alert, and no automatic revision clears a rollback
	// block until the clock is right. Only a report sent online is judged; one queued while the agent was away is old
	// when it arrives, and an online one follows it.
	clockBehind, clockJudged := clockBehindBy(body.Online, body.Clock.Wall, time.Now())
	clockFar := clockJudged && clockBehind > clockBehindCap
	if u.Broker.State == "approved" && clockJudged {
		if clockFar {
			m.raiseAlert(ctx, clockBehindAlert(u.DeviceID, clockBehind, rollback))
		} else {
			m.resolveAlert(ctx, u.DeviceID, clockBehindAlertKey, "The device's clock agrees with the server's again")
		}
	}
	switch {
	case u.Broker.State == "retired":
		// The module is being removed (contract 4.3): its services stop on purpose.
	case body.Supervisor == "starting" && startingFor > supervisorStartingCap:
		// The broker's own grace is shorter: this long in a row means it keeps restarting (contract 4.4).
		m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: "jit:supervisor", Kind: "jit", Severity: "major", Title: "JIT supervisor stopped",
			Message: supervisorStartingMessage, Notify: true})
	case body.Supervisor == "starting":
		// An install, update, boot, or a heartbeat a moment stale: no alert either way, an open one stays.
	case body.Supervisor == "stopped":
		m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: "jit:supervisor", Kind: "jit", Severity: "major", Title: "JIT supervisor stopped",
			Message: "The admin access supervisor service is not running, so temporary sign-ins cannot be closed if the broker fails.", Notify: true})
	case body.Supervisor == "running":
		m.resolveAlert(ctx, u.DeviceID, "jit:supervisor", "The JIT supervisor is running again")
	}
	// C7: a policy the device does not hold as ok for more than policyStatusCap is an alert (only an approved broker's
	// reports are timed); ok clears it.
	switch {
	case body.PolicyStatus == "ok":
		m.resolveAlert(ctx, u.DeviceID, policyAlertKey, "The device holds its admin access policy again")
	case policyBadFor > policyStatusCap:
		m.raiseAlert(ctx, policyAlert(u.DeviceID, body.PolicyStatus))
	}
	if u.Broker.State != "approved" {
		m.send(u.DeviceID, "key_status", map[string]any{"state": u.Broker.State})
		return nil
	}
	if d, err := m.loadDevice(ctx, u.DeviceID); err == nil {
		switch want := m.halted(ctx, d); {
		case want && !body.Halted:
			m.send(u.DeviceID, "halt", map[string]any{"on": true})
		case !want && body.Halted:
			// Only a newer signed policy with halt: false lifts a halt at the broker.
			m.mu.Lock()
			recent := time.Since(m.lastResend[u.DeviceID]) < time.Minute
			m.mu.Unlock()
			if !recent {
				return m.syncPolicyErr(ctx, u.DeviceID, true, true)
			}
		}
	}
	if rollback && body.Online && !clockFar {
		// The broker clears a detected clock rollback only with a new policy revision (D15). It is signed only on an
		// online report whose clock is not far behind the server's (review B-32): a revision that changes something
		// else still goes out below, and the broker gives a policy issued ahead of its clock no offline age.
		return m.syncPolicyErr(ctx, u.DeviceID, true, true)
	}
	// A revision the server never sent (a database restore lost the newer ones): sign a new one above it.
	if body.PolicyRevision > u.Broker.RevisionSent {
		// Marked in the same update (review W1T3d4-N1): if the pass below fails, the device is not counted current on rules the
		// server never built for it.
		if _, err := m.a.DB.Exec(ctx, `update jit_brokers set policy_revision_sent = $2, `+markPolicySQL+`
			where device_id = $1 and policy_revision_sent < $2`, u.DeviceID, body.PolicyRevision); err != nil {
			return err
		}
		return m.syncPolicyErr(ctx, u.DeviceID, true, true)
	}
	behind := body.PolicyRevision < u.Broker.RevisionSent
	if m.tooLargeRecently(u.DeviceID) {
		// A bundle too large to send is built again by a change, a connect, or a register at once, and by state reports
		// only every tooLargeRetry (review W1T3-N7): each build writes more than 2 MiB twice and logs. A device that is
		// behind still gets the bundle it was last sent, without a build (review W1T3d-N1): until then it would keep its
		// previous one, automatic rules included.
		if behind {
			m.resendStoredPolicy(ctx, u.DeviceID, u.Broker)
		}
		return nil
	}
	if u.Broker.PolicyDirty || behind || u.Broker.RevisionSent == 0 {
		m.mu.Lock()
		recent := time.Since(m.lastResend[u.DeviceID]) < time.Minute
		m.mu.Unlock()
		if u.Broker.PolicyDirty || u.Broker.RevisionSent == 0 || !recent {
			m.syncPolicy(ctx, u.DeviceID, behind)
		}
	}
	return nil
}

// alertCategories are the alert keys broker events may raise; anything else shares "other", so an endpoint cannot
// open an alert per made-up category. Each category the broker sends as error or critical has its own key, so an open
// alert of one category never hides another (C8).
var alertCategories = []string{"journal", "cleanup", "persistence", "child_process", "supervisor", "service", "integrity", "clock",
	"policy", "rotation_refused", "staging", "account", "native_process_watch_stopped",
	"closure_mismatch", "closure_unverified", "journal_repaired", "pipe_squatted", "native_mismatch", "envelope_too_large"}

func alertCategory(c string) string {
	c = strings.ToLower(c)
	if slices.Contains(alertCategories, c) {
		return c
	}
	return "other"
}

// envelopeRates are the most envelopes of each kind a device may send per minute (burst equal to the rate). More of a
// kind in resentOverRate are neither stored nor acknowledged, so the broker sends them again later; more of any other
// kind are acknowledged and dropped (dropOverRate, review B-29; docs/api/jit.md). Requests are also limited per
// requester in the database.
var envelopeRates = map[string]float64{"register": 10, "state": 30, "request": 60, "request_update": 120, "lease": 120,
	"login_challenge": 10, "login_state": 30, "techmode_request": 6, "event": 60, "retire": 6,
	"attempt": 60, "attempt_update": 120, "grant_state": 120, "native_attempt": 60}

// resentOverRate are the kinds that carry the record of work the server granted or of the module's own lifecycle: one
// over its rate waits for the broker's resend, because dropping it would lose a closure, a slot, a sign-in, or a
// retirement. Grants bound how many of them a device has to send. A request the broker decided from signed policy is
// such a record too (overRateResent).
var resentOverRate = map[string]bool{"register": true, "retire": true, "lease": true, "login_state": true,
	wire.UpAttempt: true, wire.UpAttemptUpdate: true, wire.UpGrantState: true}

// overRateResent reports whether an envelope over its rate waits for the broker's resend instead of being dropped.
func overRateResent(kind string, body json.RawMessage) bool {
	if resentOverRate[kind] {
		return true
	}
	if kind == "request" {
		var b struct {
			LocalDecision json.RawMessage `json:"local_decision"`
		}
		_ = json.Unmarshal(body, &b)
		return len(b.LocalDecision) > 0 && string(b.LocalDecision) != "null"
	}
	return false
}

// dropOverRate ends what the broker waits on for an envelope acknowledged and dropped over its rate (review B-29): a
// request or Technician Mode request is answered denied rate_limited, a sign-in challenge refused rate_limited, so
// the user hears at once. The first drop of a device in 10 minutes is recorded as an event.
func (m *module) dropOverRate(ctx context.Context, u *upCtx) {
	var body struct {
		LocalID          string `json:"local_id"`
		LocalChallengeID string `json:"local_challenge_id"`
	}
	_ = json.Unmarshal(u.Env.Body, &body)
	switch u.Env.Kind {
	case "request", "techmode_request":
		if localIDRe.MatchString(body.LocalID) {
			m.send(u.DeviceID, "request_state", map[string]any{"local_id": body.LocalID, "request_id": nil, "state": "denied",
				"user_message": "Too many requests at once. Please wait a minute, then try again.", "reason_code": "rate_limited",
				"cooldown_until": nil, "expires_at": nil})
		}
	case "login_challenge":
		if localIDRe.MatchString(body.LocalChallengeID) {
			m.sendChallengeState(u.DeviceID, body.LocalChallengeID, nil, "refused", "rate_limited")
		}
	}
	now := time.Now()
	m.mu.Lock()
	if m.dropNoted == nil {
		m.dropNoted = map[int64]time.Time{}
	}
	note := now.Sub(m.dropNoted[u.DeviceID]) > 10*time.Minute
	if note {
		m.dropNoted[u.DeviceID] = now
	}
	m.mu.Unlock()
	if note {
		m.event(ctx, u.DeviceID, u.ClientID, 0, "broker.rate_dropped", systemActor, map[string]any{"kind": clip(u.Env.Kind, 64), "seq": u.Env.Seq})
	}
}

type bucket struct {
	tokens float64
	last   time.Time
}

// allowEnvelope takes one token from the device's bucket for the kind. Unknown kinds share one "other" bucket per
// device (the kind is chosen by the endpoint), and buckets idle for 10 minutes are dropped.
func (m *module) allowEnvelope(deviceID int64, kind string) bool {
	rate, ok := envelopeRates[kind]
	if !ok {
		kind, rate = "other", 30
	}
	key := fmt.Sprintf("%d/%s", deviceID, kind)
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.buckets == nil {
		m.buckets = map[string]*bucket{}
	}
	if now.Sub(m.bucketsSwept) > time.Minute {
		for k, b := range m.buckets {
			if now.Sub(b.last) > 10*time.Minute {
				delete(m.buckets, k)
			}
		}
		m.bucketsSwept = now
	}
	b := m.buckets[key]
	if b == nil {
		b = &bucket{tokens: rate, last: now}
		m.buckets[key] = b
	}
	b.tokens = min(rate, b.tokens+now.Sub(b.last).Minutes()*rate)
	b.last = now
	if b.tokens < 1 {
		if time.Since(m.rateLogged[deviceID]) > 10*time.Minute {
			m.rateLogged[deviceID] = now
			slog.Warn("jit envelopes over the rate; dropping", "device", deviceID, "kind", kind)
		}
		return false
	}
	b.tokens--
	return true
}

// Each device may have at most maxDeviceEventsPerDay broker events, and maxDeviceEventBytesPerDay of them, stored
// in a day (UTC); the event trail is never pruned (review B-24). Counted in memory, so a restart starts the day over.
const (
	maxDeviceEventsPerDay     = 10000
	maxDeviceEventBytesPerDay = 32 << 20
)

type eventBudget struct {
	day     string
	count   int
	bytes   int
	alerted bool
}

// takeEventBudget counts one broker event of n bytes against the device's day. Past the budget it raises one alert
// for the day and reports false.
func (m *module) takeEventBudget(ctx context.Context, deviceID int64, n int) bool {
	day := time.Now().UTC().Format("2006-01-02")
	m.mu.Lock()
	if m.eventBudgets == nil {
		m.eventBudgets = map[int64]*eventBudget{}
	}
	b := m.eventBudgets[deviceID]
	if b == nil || b.day != day {
		if b == nil && len(m.eventBudgets) > 100000 {
			m.eventBudgets = map[int64]*eventBudget{}
		}
		b = &eventBudget{day: day}
		m.eventBudgets[deviceID] = b
	}
	over := b.count >= maxDeviceEventsPerDay || b.bytes+n > maxDeviceEventBytesPerDay
	alert := over && !b.alerted
	if over {
		b.alerted = true
	} else {
		b.count++
		b.bytes += n
	}
	m.mu.Unlock()
	if alert {
		m.raiseAlert(ctx, Alert{DeviceID: deviceID, Key: "jit:event-budget:" + day, Kind: "jit", Severity: "warning",
			Title: "Admin access module sends too many events",
			Message: fmt.Sprintf("The device sent more than %d admin access events (or %d MiB) today. Further events are not recorded until "+
				"tomorrow (UTC). Check the device's Admin access tab.", maxDeviceEventsPerDay, maxDeviceEventBytesPerDay>>20),
			Notify: false})
	}
	return !over
}

type brokerEventBody struct {
	Category string          `json:"category"`
	Severity string          `json:"severity"`
	Message  string          `json:"message"`
	Data     json.RawMessage `json:"data"`
}

func (m *module) onBrokerEvent(ctx context.Context, u *upCtx) error {
	var body brokerEventBody
	if err := json.Unmarshal(u.Env.Body, &body); err != nil {
		return err
	}
	if !m.takeEventBudget(ctx, u.DeviceID, len(u.Env.Body)) {
		return nil // acknowledged and dropped: the broker's outbox must not stall behind it
	}
	body.Category, body.Message = clip(body.Category, 64), clip(body.Message, 1000)
	switch body.Severity {
	case "info", "warning", "error", "critical":
	default:
		body.Severity = "info"
	}
	data := map[string]any{"category": body.Category, "severity": body.Severity, "message": body.Message, "pending_key": u.Pending}
	// The device's data is decoded and its strings clipped, never embedded as sent (review B-22).
	if len(body.Data) > 0 && len(body.Data) < 16<<10 {
		if d := deviceJSON(body.Data, 1000); d != nil {
			data["data"] = d
		}
	}
	// Link the event to its lease and request when it names them, so it shows in their history: change receipts of
	// tasks (category change_receipt) and child processes seen inside a lease's job (category child_process).
	var link struct {
		LeaseID string `json:"lease_id"`
		LocalID string `json:"local_id"`
		PID     *int64 `json:"pid"`
		Image   string `json:"image"`
	}
	_ = json.Unmarshal(body.Data, &link)
	var requestID int64
	leaseUID := ""
	if localIDRe.MatchString(link.LeaseID) {
		var rid *int64
		if m.a.DB.QueryRow(ctx, `select request_id from jit_leases where device_id = $1 and lease_uid = $2`, u.DeviceID, link.LeaseID).Scan(&rid) == nil {
			leaseUID, requestID = link.LeaseID, deref(rid)
		}
	}
	if requestID == 0 && localIDRe.MatchString(link.LocalID) {
		_ = m.a.DB.QueryRow(ctx, `select id from jit_requests where device_id = $1 and (local_id = $2 or $2 = any(local_ids)) order by id desc limit 1`,
			u.DeviceID, link.LocalID).Scan(&requestID)
	}
	kind := "broker.event"
	switch body.Category {
	case "change_receipt":
		kind = "task.change_receipt"
	case "clock_behind":
		// A policy arrived issued well ahead of the device clock (review B-32): offline approval is off until it is
		// corrected. data.behind_s says by how much.
		kind = "broker.clock_behind"
	case "native_first_process_unseen", "native_foreign_sign_in_failure", "native_sign_in_after_failure", nativeNotComparedCategory:
		// Warnings the broker raises about a native release (section 11.5, N11), and that a native lease held no file
		// (Fable's assessment ND-L1): native events of their own, on the lease they name.
		kind = "native." + strings.TrimPrefix(body.Category, "native_")
	case "child_process":
		kind = "lease.child_process"
		if leaseUID != "" && !u.Pending {
			child, _ := json.Marshal(map[string]any{"pid": link.PID, "image": clip(link.Image, 512), "at": time.Now().UTC()})
			_, _ = m.a.DB.Exec(ctx, `update jit_leases set children = children || jsonb_build_array($3::text::jsonb), updated_at = now()
				where device_id = $1 and lease_uid = $2 and jsonb_array_length(children) < 500`, u.DeviceID, leaseUID, string(child))
		}
	}
	m.eventLease(ctx, u.DeviceID, u.ClientID, requestID, leaseUID, kind, brokerActor, data)
	if body.Category == "native_first_process_unseen" && !u.Pending {
		// The floor (native_unseen.go): a major alert, and the hold at the second within 7 days. The warning counts once
		// per lease it names, known to the server or not (it may arrive before the lease's report).
		named := ""
		if localIDRe.MatchString(link.LeaseID) {
			named = link.LeaseID
		}
		m.nativeFirstProcessUnseen(ctx, u, requestID, named)
	}
	if !u.Pending && (body.Severity == "error" || body.Severity == "critical") {
		sev := "major"
		if body.Severity == "critical" {
			sev = "critical"
		}
		m.raiseAlert(ctx, Alert{DeviceID: u.DeviceID, Key: "jit:event:" + alertCategory(body.Category), Kind: "jit",
			Severity: sev, Title: "Admin access: " + nonEmpty(body.Category, "problem"), Message: body.Message, Notify: true})
	}
	return nil
}

// expireIssuedGrants marks every unredeemed grant of a device expired (key change, halt) and revokes them on the
// endpoint.
func (m *module) expireIssuedGrants(ctx context.Context, deviceID int64, reason string) {
	m.revokeGrants(ctx, deviceID, 0, 0, reason)
}

// revokeGrants takes back what a device was granted and has not used: its unanswered grants (invalidated, and revoked
// on the endpoint) and its open approvals (decisions revoked, so no attempt can redeem them again), for the whole
// device (requestID 0), one request, or one technician's approvals. It takes the broker row lock the issuer holds
// while it signs, so a grant being issued right now is either revoked here or refused by the issuer's final check.
// A revoked decision whose slot a grant still holds keeps it: the broker's grant_state settles that grant, and a
// lease it started is revoked as one in use after revocation.
func (m *module) revokeGrants(ctx context.Context, deviceID, requestID, technicianID int64, reason string) {
	var ids []string
	var ends []*decisionEnd
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		ends = nil
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `update jit_grants set state = 'invalidated' where device_id = $1 and state = 'issued'
			and ($2 = 0 or request_id = $2) and ($3 = 0 or technician_id = $3) returning id::text`, deviceID, requestID, technicianID)
		if err != nil {
			return err
		}
		if ids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `select id from jit_decisions where device_id = $1 and state in ('redeemable', 'reserved')
			and ($2 = 0 or request_id = $2) and ($3 = 0 or (actor_type = 'technician' and user_id = $3)) order by id`, deviceID, requestID, technicianID)
		if err != nil {
			return err
		}
		decisions, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		for _, id := range decisions {
			de, err := m.endDecisionTx(ctx, tx, id, "revoked", "expired_grant", "The approval was withdrawn.")
			if err != nil {
				return err
			}
			if de != nil {
				ends = append(ends, de)
			}
		}
		return nil
	})
	if err != nil {
		slog.Warn("jit revoke grants", "device", deviceID, "err", err)
		return
	}
	for _, id := range ids {
		m.send(deviceID, "revoke", map[string]any{"scope": "grant", "id": id, "reason": reason, "urgent": true})
	}
	for _, de := range ends {
		m.reportEnd(ctx, de, systemActor)
	}
}

// resendQueue is how many frames the agent released before WS4's b716b99 queued for the broker before it dropped one,
// silently (agent/src/jit/relay.rs, DOWN_QUEUE). The agent of b716b99 queues 4096 frames or 16 MiB and, when that
// overflows, empties the queue and reconnects, so the connect sends everything open again (onConnect). The resends
// after a connect or register come in one burst with the policy, halt, and key rotation frames, so the lists that could
// be long stay capped for the old agent until the lab devices run the new one (reviews W4T3-N3 and W4T3-L1): grant
// revokes to resendRevokesMax, local approvals taken back to resendRequestRevokesMax, open approvals to
// resendDecisionsMax (gate review, suspected item "queue sizes", confirmed). Lease revokes are not capped.
//
// The new agent does not lift the caps by itself (review W1T3d-N5): the server's own send buffer is 256 frames per
// agent, and a full buffer closes the connection (rmm/hub.go push, the channel made in rmm/gateway.go), whose
// reconnect sends the same burst again. A policy frame can be 2.67 MiB, and everything queues behind it on a slow link.
// So if these caps are raised, the whole connect burst, the policy frame, the uncapped lease revokes, and a grant and a
// grant query per open grant included, must stay well under 256, or the resend must pace itself against that buffer.
const (
	resendQueue             = 64
	resendRevokesMax        = resendQueue / 2
	resendRequestRevokesMax = resendQueue / 8
	resendDecisionsMax      = resendQueue / 4
)

// resendGrantRevocations repeats the revoke of every grant of the device that the server took back (invalidated) and
// that is not yet past its validity (redeem_by), newest first and at most resendRevokesMax. A grant the broker itself
// reported void is invalidated too, but needs no revoke: it is left out (fate set), so it takes no place under the cap
// (review W4T3, section 3). A broker that restarted before it could journal a revoke, or whose agent threw the frame
// away, gets it back with its next connect or register; the L3 resend covers only a revoke that raced its grant frame.
// A revoke only takes away, so repeats are harmless.
func (m *module) resendGrantRevocations(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select id::text from jit_grants where device_id = $1 and state = 'invalidated' and fate is null
		and redeem_by > now() order by redeem_by desc limit $2`, deviceID, resendRevokesMax)
	if err != nil {
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return
	}
	for _, id := range ids {
		m.send(deviceID, "revoke", map[string]any{"scope": "grant", "id": id, "reason": "The approval was withdrawn.", "urgent": true})
	}
}

// updateAskClosures is how recently a lease whose closure is unverified must have closed for revokeLeasesForUpdate to
// ask the device about it again: the broker keeps a lease it closed with verification for 7 days from its own close
// (KEEP_CLOSED_S in agent/crates/jit-broker/src/journal.rs), so a closure verified on the device while its reports
// were dropped can be recovered only within that time. closed_at is the close the device reported (review
// W1T3d3-N4), on the device's clock; a day is kept in hand for the difference between the clocks.
const updateAskClosures = 6 * 24 * time.Hour

// resendRequestRevocations repeats the revoke of each local approval the server took back: a request the broker
// approved by itself from its signed policy, recorded with the flag local_decision_revoked (requests.go). The broker
// ends the request, or the leases it started for it (review W4T3-L1, the frames it lists). It is an early signal only,
// for a request whose lease the server has not seen yet: a lease the device reports under such a request is answered
// with a lease revoke and marked revoke-requested (onLease, review W1T3d-L1), and that revoke is repeated at every
// connect and register with no cap while the lease is open (resendRevocations). Only the requests of the last day,
// newest first and at most resendRequestRevokesMax. A request the device approved by itself waits there at most
// pending_lifetime_s (up to a day) for its user to confirm, and its lease then runs at most app_max_s (up to an hour),
// so at the settings' maximums a lease can outlast the window by an hour; it is then ended by its lease revoke, or at
// the latest by its own deadline, which holds with no server at all. A revoke only takes away, so repeats are
// harmless; a local ID the broker no longer knows is ignored.
func (m *module) resendRequestRevocations(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select local_id, coalesce(nullif(user_message, ''), $2) from jit_requests where device_id = $1
		and 'local_decision_revoked' = any(flags) and created_at > now() - interval '1 day' order by id desc limit $3`,
		deviceID, "the server does not allow this request", resendRequestRevokesMax)
	if err != nil {
		return
	}
	type taken struct{ local, reason string }
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (taken, error) {
		var t taken
		return t, row.Scan(&t.local, &t.reason)
	})
	if err != nil {
		return
	}
	for _, t := range list {
		m.send(deviceID, "revoke", map[string]any{"scope": "request", "id": t.local, "reason": t.reason, "urgent": true})
	}
}

// resendRevocations repeats revocations the device may have missed while it was offline.
func (m *module) resendRevocations(ctx context.Context, deviceID int64) {
	// A lease whose closure is unverified gets its revocation again only while the device has not reported since it
	// was asked (every lease report moves updated_at), so a lease the device still holds is not asked on every reconnect.
	rows, err := m.a.DB.Query(ctx, `select lease_uid, coalesce(revoke_reason, ''), revoke_urgent from jit_leases where device_id = $1
		and revoke_requested_at is not null and (state in ('starting', 'active', 'closing')
			or (state = 'closure_unverified' and revoke_requested_at >= updated_at))`, deviceID)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var uid, reason string
		var urgent bool
		if rows.Scan(&uid, &reason, &urgent) == nil {
			m.send(deviceID, "revoke", map[string]any{"scope": "lease", "id": uid, "reason": reason, "urgent": urgent})
		}
	}
}

// resendDecisions tells a reconnecting device where its open approvals stand, and repeats the launch intents it may
// have missed, the newest resendDecisionsMax. Unsigned frames: they authorize nothing.
func (m *module) resendDecisions(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select id, intent_id is not null from jit_decisions where device_id = $1 and state in ('redeemable', 'reserved')
		and redeem_until > now() order by id desc limit $2`, deviceID, resendDecisionsMax)
	if err != nil {
		return
	}
	type open struct {
		id     int64
		intent bool
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (open, error) {
		var o open
		return o, row.Scan(&o.id, &o.intent)
	})
	if err != nil {
		return
	}
	for _, o := range list {
		m.sendDecision(ctx, o.id)
		if o.intent {
			m.sendLaunchIntent(ctx, o.id)
		}
	}
}

// endForUpdate ends what a broker that needs an update can no longer serve (D31): its waiting requests and open
// approvals end with update_required, and its grants not yet redeemed are revoked.
func (m *module) endForUpdate(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `update jit_requests set state = 'canceled', reason_code = 'update_required', user_message = $3,
			version = version + 1, updated_at = now()
		where device_id = $1 and state = any($2) returning id, client_id`,
		deviceID, pendingStates, userText("update_required"))
	var canceled []offRequest
	if err == nil {
		canceled, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (offRequest, error) {
			var o offRequest
			return o, row.Scan(&o.ID, &o.ClientID)
		})
	}
	if err != nil {
		// What follows takes access away on its own: it still runs (review W1T3-N6), and the next register repeats this.
		slog.Warn("jit cancel requests of a broker that needs an update", "device", deviceID, "err", err)
	}
	for _, r := range canceled {
		m.event(ctx, deviceID, r.ClientID, r.ID, "request.canceled", systemActor, map[string]any{"reason_code": "update_required"})
		m.sendRequestState(ctx, r.ID)
	}
	var open []int64
	if rows, err := m.a.DB.Query(ctx, `select id from jit_decisions where device_id = $1 and state in ('redeemable', 'reserved')`, deviceID); err == nil {
		open, _ = pgx.CollectRows(rows, pgx.RowTo[int64])
	}
	for _, id := range open {
		if err := m.endDecision(ctx, id, "revoked", "update_required", userText("update_required"), systemActor); err != nil {
			slog.Warn("jit revoke approval of a broker that needs an update", "decision", id, "err", err)
		}
	}
	m.revokeGrants(ctx, deviceID, 0, 0, "the admin access module needs an update")
	m.revokeLeasesForUpdate(ctx, deviceID)
}

// revokeLeasesForUpdate asks the device to end every lease the server holds open for it (review W1C-L2). While the
// broker needs an update, its lease reports are acknowledged and not stored (leaseUpdateRequired), so a row already
// open could not be closed by them. Marked revoke-requested now, the revoke is repeated at every connect and register
// (resendRevocations), and the updated broker's answer, its closure or no-record, settles the row. A lease already
// asked to end keeps the reason it was asked with (its event was recorded then) and is made urgent. A lease whose
// closure is unverified is asked again too (review W1T3-N6), as a technician's revoke asks it: its request time moves
// to now, so resendRevocations repeats it until the updated broker reports, and a closure the device verified while
// its reports were dropped reaches the server. Only one the device can still answer (review W1T3d-L3): not one
// settled as no-record (the device has nothing left to report, as for a technician's revoke), and only one closed in
// the last updateAskClosures. The broker keeps a closure it verified that long and an unverified one indefinitely, so
// asking about an older one can only bring back the closure already stored, or a no-record answer that would settle
// an incident reported long ago as a new one; and each one asked is repeated at every connect until it is answered.
func (m *module) revokeLeasesForUpdate(ctx context.Context, deviceID int64) {
	reason := userText("update_required")
	rows, err := m.a.DB.Query(ctx, `update jit_leases l set
			revoke_requested_at = case when l.state = 'closure_unverified' then now() else coalesce(l.revoke_requested_at, now()) end,
			revoke_reason = coalesce(l.revoke_reason, $2), revoke_urgent = true, updated_at = now()
		from (select id, revoke_requested_at is null as first from jit_leases
			where device_id = $1 and (state in ('starting', 'active', 'closing')
				or (state = 'closure_unverified' and not coalesce(outcome->'no_record' = 'true'::jsonb, false)
					and closed_at > now() - $3 * interval '1 second'))
			for update) o
		where l.id = o.id
		returning l.lease_uid, l.client_id, coalesce(l.request_id, 0), l.revoke_reason, o.first`, deviceID, reason, int64(updateAskClosures/time.Second))
	if err != nil {
		slog.Warn("jit revoke the leases of a broker that needs an update", "device", deviceID, "err", err)
		return
	}
	type open struct {
		uid, reason     string
		client, request int64
		first           bool
	}
	leases, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (open, error) {
		var o open
		return o, row.Scan(&o.uid, &o.client, &o.request, &o.reason, &o.first)
	})
	if err != nil {
		slog.Warn("jit revoke the leases of a broker that needs an update", "device", deviceID, "err", err)
		return
	}
	for _, l := range leases {
		delivered := m.send(deviceID, "revoke", map[string]any{"scope": "lease", "id": l.uid, "reason": l.reason, "urgent": true})
		if l.first {
			m.eventLease(ctx, deviceID, l.client, l.request, l.uid, "lease.revoke_requested", systemActor, map[string]any{"lease_id": l.uid,
				"reason": reason, "reason_code": "update_required", "urgent": true, "delivered": delivered})
		}
	}
}
