package jit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The JIT event trail (D16): append-only rows, one hash chain per device (device 0 for events without one). Each
// row stores the canonical JSON it hashed and hash = SHA-256(prev_hash || "\n" || body), so a missing, reordered,
// or altered row breaks the chain. That is tamper-evident, not tamper-proof: someone who can write the database can
// rebuild a chain.

// genesisHash is the prev_hash of the first row of every chain.
const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// eventBody is what each row hashes. Field order is fixed by the struct.
type eventBody struct {
	DeviceID  int64  `json:"device_id"`
	Seq       int64  `json:"seq"`
	At        string `json:"at"`
	Kind      string `json:"kind"`
	ClientID  int64  `json:"client_id,omitempty"`
	RequestID int64  `json:"request_id,omitempty"`
	LeaseID   string `json:"lease_id,omitempty"`
	ActorType string `json:"actor_type"` // technician | broker | system | rule
	ActorID   int64  `json:"actor_id,omitempty"`
	ActorName string `json:"actor_name,omitempty"`
	Data      any    `json:"data,omitempty"`
}

type actor struct {
	Type string
	ID   int64
	Name string
}

var systemActor = actor{Type: "system"}
var brokerActor = actor{Type: "broker"}

func chainHash(prev string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write([]byte{'\n'})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// event appends one row to the device's chain. Failures are logged, never returned: an event must not break the
// action it records, which has already happened.
func (m *module) event(ctx context.Context, deviceID, clientID, requestID int64, kind string, who actor, data any) {
	m.eventLease(ctx, deviceID, clientID, requestID, "", kind, who, data)
}

// eventLease is event for something that belongs to a lease (shown in the lease's history).
func (m *module) eventLease(ctx context.Context, deviceID, clientID, requestID int64, leaseUID, kind string, who actor, data any) {
	ctx = context.WithoutCancel(ctx)
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		return appendEvent(ctx, tx, deviceID, clientID, requestID, leaseUID, kind, who, data)
	})
	if err != nil {
		slog.Warn("jit event insert failed", "device", deviceID, "kind", kind, "err", err)
	}
}

func appendEvent(ctx context.Context, tx pgx.Tx, deviceID, clientID, requestID int64, leaseUID, kind string, who actor, data any) error {
	// The head row serializes appends to one chain.
	if _, err := tx.Exec(ctx, `insert into jit_event_heads(device_id, seq, hash) values($1, 0, $2) on conflict do nothing`,
		deviceID, genesisHash); err != nil {
		return err
	}
	var seq int64
	var prev string
	if err := tx.QueryRow(ctx, `select seq, hash from jit_event_heads where device_id = $1 for update`, deviceID).Scan(&seq, &prev); err != nil {
		return err
	}
	seq++
	eb := eventBody{DeviceID: deviceID, Seq: seq, At: time.Now().UTC().Format(time.RFC3339Nano), Kind: kind,
		ClientID: clientID, RequestID: requestID, LeaseID: leaseUID, ActorType: who.Type, ActorID: who.ID, ActorName: who.Name, Data: data}
	body, err := json.Marshal(eb)
	if err != nil {
		return err
	}
	// The body is read back as jsonb, which refuses a NUL character and a lone surrogate that JSON itself allows. A
	// row with one would make every page that lists it fail for good (the table is append-only), so such text is
	// removed from the data first, and if that is not enough the data is replaced with a note (review B-22).
	if !jsonbSafe(body) {
		eb.Data, eb.ActorName = scrubJSON(eb.Data), strings.ReplaceAll(eb.ActorName, "\x00", "")
		if body, err = json.Marshal(eb); err != nil {
			return err
		}
		if !jsonbSafe(body) {
			eb.Data = map[string]any{"note": "the event's data could not be stored"}
			if body, err = json.Marshal(eb); err != nil {
				return err
			}
		}
	}
	hash := chainHash(prev, body)
	if _, err := tx.Exec(ctx, `insert into jit_events(device_id, seq, client_id, request_id, lease_uid, kind, body, prev_hash, hash)
		values($1, $2, nullif($3, 0), nullif($4, 0), nullif($5, ''), $6, $7, $8, $9)`, deviceID, seq, clientID, requestID, leaseUID, kind, string(body), prev, hash); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `update jit_event_heads set seq = $2, hash = $3 where device_id = $1`, deviceID, seq, hash)
	return err
}

// chainRow is one stored event as verifyChain reads it, with the columns that must agree with its hashed body.
type chainRow struct {
	Seq       int64
	Body      string
	PrevHash  string
	Hash      string
	ClientID  int64 // 0 when null
	RequestID int64 // 0 when null
	LeaseUID  string
	Kind      string
}

// verifyChain checks one device's rows in seq order, continuing from a verified point (startSeq 0 and the genesis
// hash for the whole chain). It returns false at the first gap, broken link, wrong hash, body that names another
// device or seq, or column (client, request, lease, kind) that does not match the hashed body.
func verifyChain(deviceID int64, rows []chainRow, startSeq int64, startHash string, headSeq int64, headHash string) bool {
	prev := startHash
	want := startSeq + 1
	for _, r := range rows {
		if r.Seq != want || r.PrevHash != prev || chainHash(prev, []byte(r.Body)) != r.Hash {
			return false
		}
		var b eventBody
		if json.Unmarshal([]byte(r.Body), &b) != nil || b.DeviceID != deviceID || b.Seq != r.Seq || b.ClientID != r.ClientID ||
			b.RequestID != r.RequestID || b.LeaseID != r.LeaseUID || b.Kind != r.Kind {
			return false
		}
		prev = r.Hash
		want++
	}
	return headSeq == want-1 && (headSeq == startSeq && headHash == startHash || headHash == prev)
}

// jsonbSafe reports whether PostgreSQL's jsonb accepts the JSON text b: no \u0000 escape and no unpaired surrogate.
func jsonbSafe(b []byte) bool {
	hex4 := func(at int) (uint64, bool) {
		if at+4 > len(b) {
			return 0, false
		}
		v, err := strconv.ParseUint(string(b[at:at+4]), 16, 16)
		return v, err == nil
	}
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		if i+1 >= len(b) {
			return false
		}
		if b[i+1] != 'u' {
			i++
			continue
		}
		v, ok := hex4(i + 2)
		switch {
		case !ok || v == 0 || v >= 0xDC00 && v <= 0xDFFF:
			return false
		case v >= 0xD800 && v <= 0xDBFF:
			if i+8 > len(b) || b[i+6] != '\\' || b[i+7] != 'u' {
				return false
			}
			if w, ok := hex4(i + 8); !ok || w < 0xDC00 || w > 0xDFFF {
				return false
			}
			i += 11
		default:
			i += 5
		}
	}
	return true
}

// scrubJSON returns v as plain JSON values with NUL characters removed from every string and key. Decoding turns an
// unpaired surrogate into U+FFFD.
func scrubJSON(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return walkJSON(b, func(s string) string { return strings.ReplaceAll(s, "\x00", "") })
}

// deviceJSON is JSON a device sent, decoded and with every string and key passed through clip, for embedding in an
// event: never stored as sent (review B-22). nil when it is not JSON.
func deviceJSON(raw json.RawMessage, maxString int) any {
	return walkJSON(raw, func(s string) string { return clip(s, maxString) })
}

func walkJSON(raw []byte, fix func(string) string) any {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return nil
	}
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case string:
			return fix(t)
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
			return t
		case map[string]any:
			out := make(map[string]any, len(t))
			for k, x := range t {
				out[fix(k)] = walk(x)
			}
			return out
		}
		return v
	}
	return walk(v)
}

// rawBodies passes each row's stored event body on as the JSON it is, instead of casting it to jsonb in the query:
// a row stored before jsonbSafe existed would make the cast, and so the whole page, fail.
func rawBodies(rows []map[string]any) {
	for _, row := range rows {
		if s, ok := row["body"].(string); ok && json.Valid([]byte(s)) {
			row["body"] = json.RawMessage(s)
		}
	}
}
