package jit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// The server's JIT policy and grant keys (D3): Ed25519, created on first use, the seed sealed with the vault, and
// separate from every other key the server holds.
//
// Rotation (contract 4.2, 4.4): a new key becomes "active" and the old one "retiring". Every broker gets a rotate
// statement signed with the old key; it re-registers naming the new key in its pins. Until it does, a device keeps
// getting policy and grants signed with the key it pinned. The old key is retired once no approved broker pins it.

const keyLockID int64 = 0x6a69745f6b657973 // "jit_keys": one server at a time creates or rotates a key

// keyCacheTTL bounds how long a key read from the database is reused: a rotation on another server is seen within it.
const keyCacheTTL = time.Minute

type serverKey struct {
	KeyID string
	Pub   ed25519.PublicKey
	Priv  ed25519.PrivateKey
	State string
}

type keyCache struct {
	mu       sync.Mutex
	active   map[string]*serverKey // purpose -> active key
	byID     map[string]*serverKey // key_id -> key (active or retiring)
	loadedAt time.Time
}

func (m *module) openKey(keyID string, pub, sealed []byte, purpose, state string) (*serverKey, error) {
	seedText, err := m.a.Vault.Open(sealed)
	if err != nil {
		return nil, fmt.Errorf("open the JIT %s key: %w", purpose, err)
	}
	seed, err := base64.StdEncoding.DecodeString(seedText)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("the stored JIT %s key is damaged", purpose)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if !priv.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(pub)) || KeyID(pub) != keyID {
		return nil, fmt.Errorf("the stored JIT %s key does not match its public key", purpose)
	}
	return &serverKey{KeyID: keyID, Pub: ed25519.PublicKey(pub), Priv: priv, State: state}, nil
}

func newSeed() ([]byte, ed25519.PrivateKey, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	return seed, ed25519.NewKeyFromSeed(seed), nil
}

// loadKeys reads every active and retiring key, creating the active ones on first use.
func (m *module) loadKeys(ctx context.Context) error {
	if m.keys.active != nil && time.Since(m.keys.loadedAt) < keyCacheTTL {
		return nil
	}
	active, byID := map[string]*serverKey{}, map[string]*serverKey{}
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, keyLockID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select purpose, key_id, public_key, key_enc, state from jit_keys where state in ('active', 'retiring')`)
		if err != nil {
			return err
		}
		type row struct {
			purpose, keyID, state string
			pub, sealed           []byte
		}
		var list []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.purpose, &r.keyID, &r.pub, &r.sealed, &r.state); err != nil {
				rows.Close()
				return err
			}
			list = append(list, r)
		}
		rows.Close()
		for _, r := range list {
			k, err := m.openKey(r.keyID, r.pub, r.sealed, r.purpose, r.state)
			if err != nil {
				return err
			}
			byID[k.KeyID] = k
			if r.state == "active" {
				active[r.purpose] = k
			}
		}
		for _, purpose := range []string{"policy", "grant"} {
			if active[purpose] != nil {
				continue
			}
			seed, priv, err := newSeed()
			if err != nil {
				return err
			}
			sealed, err := m.a.Vault.Seal(base64.StdEncoding.EncodeToString(seed))
			if err != nil {
				return err
			}
			pub := priv.Public().(ed25519.PublicKey)
			k := &serverKey{KeyID: KeyID(pub), Pub: pub, Priv: priv, State: "active"}
			if _, err := tx.Exec(ctx, `insert into jit_keys(purpose, key_id, public_key, key_enc) values($1, $2, $3, $4)`,
				purpose, k.KeyID, []byte(pub), sealed); err != nil {
				return err
			}
			active[purpose], byID[k.KeyID] = k, k
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.keys.active, m.keys.byID, m.keys.loadedAt = active, byID, time.Now()
	return nil
}

// key returns the active key for purpose ("policy" or "grant"), creating it on first use.
func (m *module) key(ctx context.Context, purpose string) (*serverKey, error) {
	m.keys.mu.Lock()
	defer m.keys.mu.Unlock()
	if err := m.loadKeys(ctx); err != nil {
		return nil, err
	}
	return m.keys.active[purpose], nil
}

// signingKey is the key to sign for a device with: the one its broker pinned while that key is still retiring (the
// broker has not taken the rotation yet), otherwise the active one.
func (m *module) signingKey(ctx context.Context, purpose string, b *broker) (*serverKey, error) {
	m.keys.mu.Lock()
	defer m.keys.mu.Unlock()
	if err := m.loadKeys(ctx); err != nil {
		return nil, err
	}
	if b != nil {
		pinned := b.Pins.PolicyKeyID
		if purpose == "grant" {
			pinned = b.Pins.GrantKeyID
		}
		if k := m.keys.byID[pinned]; k != nil && k.State == "retiring" {
			return k, nil
		}
	}
	return m.keys.active[purpose], nil
}

func (m *module) forgetKeys() {
	m.keys.mu.Lock()
	m.keys.active, m.keys.byID = nil, nil
	m.keys.mu.Unlock()
}

// pinsBody is the body of a "pins" control frame: the public keys the broker pins on first contact.
func (m *module) pinsBody(ctx context.Context) (map[string]any, error) {
	pk, err := m.key(ctx, "policy")
	if err != nil {
		return nil, err
	}
	gk, err := m.key(ctx, "grant")
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"policy_key": base64.StdEncoding.EncodeToString(pk.Pub), "policy_key_id": pk.KeyID,
		"grant_key": base64.StdEncoding.EncodeToString(gk.Pub), "grant_key_id": gk.KeyID,
	}, nil
}

// rotationStatement is what the old key signs (domain itkj-jit-rotate-v1).
type rotationStatement struct {
	V        int    `json:"v"`
	Purpose  string `json:"purpose"`
	OldKeyID string `json:"old_key_id"`
	NewKey   string `json:"new_key"`
	IssuedAt string `json:"issued_at"`
}

// POST /jit/keys/rotate {purpose} [admin]
func (m *module) rotateKey(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Purpose string `json:"purpose"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Purpose != "policy" && in.Purpose != "grant" {
		return httpx.BadRequest("purpose must be policy or grant")
	}
	ctx := r.Context()
	if err := humanTech(auth.From(ctx), true); err != nil {
		return err
	}
	if _, err := m.key(ctx, in.Purpose); err != nil { // the active key exists from here on
		return err
	}
	var oldID, newID string
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, keyLockID); err != nil {
			return err
		}
		var retiring int
		if err := tx.QueryRow(ctx, `select count(*) from jit_keys where purpose = $1 and state = 'retiring'`, in.Purpose).Scan(&retiring); err != nil {
			return err
		}
		if retiring > 0 {
			return errConflict("an earlier rotation of this key is still waiting for devices to take it", "rotation_in_progress")
		}
		var pub, sealed []byte
		if err := tx.QueryRow(ctx, `select key_id, public_key, key_enc from jit_keys where purpose = $1 and state = 'active' for update`, in.Purpose).
			Scan(&oldID, &pub, &sealed); err != nil {
			return err
		}
		old, err := m.openKey(oldID, pub, sealed, in.Purpose, "active")
		if err != nil {
			return err
		}
		seed, priv, err := newSeed()
		if err != nil {
			return err
		}
		newPub := priv.Public().(ed25519.PublicKey)
		newID = KeyID(newPub)
		newSealed, err := m.a.Vault.Seal(base64.StdEncoding.EncodeToString(seed))
		if err != nil {
			return err
		}
		statement, _ := json.Marshal(rotationStatement{V: 1, Purpose: in.Purpose, OldKeyID: oldID,
			NewKey: base64.StdEncoding.EncodeToString(newPub), IssuedAt: time.Now().UTC().Format(time.RFC3339)})
		signed := Sign(domainRotate, statement, old.Priv)
		sig, _ := base64.StdEncoding.DecodeString(signed.Signature)
		if _, err := tx.Exec(ctx, `update jit_keys set state = 'retiring' where key_id = $1`, oldID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `insert into jit_keys(purpose, key_id, public_key, key_enc, replaces_key_id, rotate_statement, rotate_signature)
			values($1, $2, $3, $4, $5, $6, $7)`, in.Purpose, newID, []byte(newPub), newSealed, oldID, statement, sig)
		return err
	})
	if err != nil {
		return err
	}
	m.forgetKeys()
	u := auth.From(ctx)
	m.a.Audit(r, "jit.key_rotate", "jit_key", newID, 0, fmt.Sprintf("Rotated the admin access %s key (%s replaces %s)", in.Purpose, newID, oldID))
	m.event(ctx, 0, 0, 0, "keys.rotated", techActor(u), map[string]any{"purpose": in.Purpose, "old_key_id": oldID, "new_key_id": newID})
	sent := 0
	// Every approved broker that pins the old key, one that needs an update included (review W1C-N1): the statement is
	// signed by the key it already pins and grants nothing, and retireKeys waits for every approved broker that pins a
	// retiring key, whatever its contract. A broker that needs an update gets no rotation at connect or register, so
	// it takes one only here.
	rows, err := m.a.DB.Query(ctx, `select device_id from jit_brokers where state = 'approved' and pins->>$1 = $2`, in.Purpose+"_key_id", oldID)
	if err == nil {
		ids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
		for _, id := range ids {
			if m.sendRotations(ctx, id) {
				sent++
			}
		}
	}
	httpx.OK(w, map[string]any{"purpose": in.Purpose, "old_key_id": oldID, "new_key_id": newID, "sent": sent})
	return nil
}

// sendRotations sends a device the rotate statement for every key it pins that is retiring. It reports whether
// anything was sent.
func (m *module) sendRotations(ctx context.Context, deviceID int64) bool {
	rows, err := m.a.DB.Query(ctx, `select k.key_id, k.rotate_statement, k.rotate_signature, k.replaces_key_id from jit_keys k
		join jit_keys old on old.key_id = k.replaces_key_id and old.state = 'retiring'
		join jit_brokers b on b.device_id = $1 and b.state = 'approved'
			and (b.pins->>'policy_key_id' = old.key_id or b.pins->>'grant_key_id' = old.key_id)
		where k.state = 'active' and k.rotate_statement is not null`, deviceID)
	if err != nil {
		return false
	}
	defer rows.Close()
	sent := false
	for rows.Next() {
		var newID, oldID string
		var st, sig []byte
		if rows.Scan(&newID, &st, &sig, &oldID) != nil {
			continue
		}
		s := Signed{KeyID: oldID, Statement: base64.StdEncoding.EncodeToString(st), Signature: base64.StdEncoding.EncodeToString(sig)}
		sent = m.send(deviceID, "rotate", s) || sent
	}
	return sent
}

// POST /jit/keys/{key_id}/retire [admin, second factor]: retire a retiring key now, without waiting for every device
// to take the rotation. Brokers that still pin it can no longer verify anything the server signs; their keys are
// revoked (they need the module reinstalled and the new registration accepted), so one stale device cannot hold an
// emergency rotation back.
func (m *module) forceRetireKey(w http.ResponseWriter, r *http.Request) error {
	keyID := chi.URLParam(r, "key_id")
	ctx := r.Context()
	u := auth.From(ctx)
	if err := humanTech(u, true); err != nil {
		return err
	}
	var purpose string
	err := m.a.DB.QueryRow(ctx, `update jit_keys set state = 'retired', retired_at = now() where key_id = $1 and state = 'retiring'
		returning purpose`, keyID).Scan(&purpose)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict("no retiring key with that key_id", "not_retiring")
	}
	if err != nil {
		return err
	}
	m.forgetKeys()
	rows, err := m.a.DB.Query(ctx, `update jit_brokers set state = 'revoked', updated_at = now() where state = 'approved' and pins->>$1 = $2
		returning device_id, (select client_id from devices where id = jit_brokers.device_id)`, purpose+"_key_id", keyID)
	if err != nil {
		return err
	}
	type dev struct{ id, client int64 }
	var stale []dev
	for rows.Next() {
		var d dev
		if rows.Scan(&d.id, &d.client) == nil {
			stale = append(stale, d)
		}
	}
	rows.Close()
	for _, d := range stale {
		m.expireIssuedGrants(ctx, d.id, "server key retired")
		m.send(d.id, "key_status", map[string]any{"state": "revoked"})
		m.event(ctx, d.id, d.client, 0, "broker.key_revoked", techActor(u), map[string]any{"reason": "still pinned a force-retired server key", "key_id": keyID})
	}
	m.a.Audit(r, "jit.key_force_retire", "jit_key", keyID, 0, fmt.Sprintf("Force-retired the admin access %s key %s; %d device(s) revoked", purpose, keyID, len(stale)))
	m.event(ctx, 0, 0, 0, "keys.retired", techActor(u), map[string]any{"key_id": keyID, "purpose": purpose, "forced": true, "devices_revoked": len(stale)})
	httpx.OK(w, map[string]any{"key_id": keyID, "purpose": purpose, "devices_revoked": len(stale)})
	return nil
}

// retireKeys retires retiring keys that no approved broker pins any more.
func (m *module) retireKeys(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `update jit_keys k set state = 'retired', retired_at = now() where state = 'retiring'
		and not exists (select 1 from jit_brokers b where b.state = 'approved'
			and (b.pins->>'policy_key_id' = k.key_id or b.pins->>'grant_key_id' = k.key_id))
		returning key_id, purpose`)
	if err != nil {
		return
	}
	type retired struct{ id, purpose string }
	var list []retired
	for rows.Next() {
		var x retired
		if rows.Scan(&x.id, &x.purpose) == nil {
			list = append(list, x)
		}
	}
	rows.Close()
	if len(list) > 0 {
		m.forgetKeys()
	}
	for _, x := range list {
		m.event(ctx, 0, 0, 0, "keys.retired", systemActor, map[string]any{"key_id": x.id, "purpose": x.purpose})
	}
}

// GET /jit/keys [admin]: the keys and, for retiring ones, how many devices still pin them.
func (m *module) listKeys(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select k.key_id, k.purpose, k.state, k.replaces_key_id, k.created_at, k.retired_at,
			(select count(*) from jit_brokers b where b.state = 'approved'
				and (b.pins->>'policy_key_id' = k.key_id or b.pins->>'grant_key_id' = k.key_id)) as devices_pinning
		from jit_keys k order by k.created_at desc`)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}
