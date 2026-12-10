package rmm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Signed publisher lists (section 10 of docs/agent-protocol.md).
//
// The publisher list tells agents which signers they accept for builds. Without a signature on it, whoever
// can answer for the server could replace it. So the server signs every list with an Ed25519 key of its own
// (the list key), and the agent pins the list key the first time it receives a signed list: at installation,
// or once after upgrading to an agent that knows about signed lists. From then on the agent accepts only a
// list that key signed, with a higher number than the one it holds, and never an empty one.
//
// The list key is separate from the code-signing certificate on purpose: the certificate can be replaced or
// uploaded, the server does not hold it at all in "presigned" mode, and a publicly trusted certificate's key
// lives in hardware the server cannot use. The list key stays the same through all of that, so replacing the
// certificate is just a new list. If the list key is lost (the database or the vault's master key is gone),
// agents refuse every list the server sends from then on and keep the publishers they hold; each device is
// brought back by installing the agent over itself with an enrollment token (docs/remote-access.md).

const (
	signingListLockID = signingLockID + 1 // advisory lock: one server at a time creates the key or numbers a list
	// signingListContext is signed together with the statement, so a signature made for anything else with
	// this key can never pass for a list.
	signingListContext = "itkj-publisher-list-v1\n"
	signingListsKept   = 50
)

// signingListStatement is what the list key signs. The agent takes the publishers from here, not from the
// unsigned fields beside it.
type signingListStatement struct {
	V          int                `json:"v"`
	Seq        int64              `json:"seq"`
	Key        string             `json:"key"` // base64 of the public key that signs it
	IssuedAt   string             `json:"issued_at"`
	Publishers []signingPublisher `json:"publishers"`
}

// signedPublisherList is the "list" object of a "signing" message.
type signedPublisherList struct {
	Key       string `json:"key"`       // base64 Ed25519 public key
	Statement string `json:"statement"` // base64 of the statement's JSON
	Signature string `json:"signature"` // base64 Ed25519 signature over signingListContext + statement
	Seq       int64  `json:"-"`
}

// signingListMessage is the signed bytes for a statement.
func signingListMessage(statement []byte) []byte {
	return append([]byte(signingListContext), statement...)
}

// publishersDigest identifies a list's content: the publishers exactly as they are sent.
func publishersDigest(publishers []signingPublisher) (string, error) {
	b, err := json.Marshal(publishers)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// signingListKeyTx returns the current list key, creating it on first use. It runs inside the caller's
// transaction, which holds the advisory lock.
func (m *module) signingListKeyTx(ctx context.Context, tx pgx.Tx) (int64, ed25519.PrivateKey, error) {
	var id int64
	var sealed []byte
	err := tx.QueryRow(ctx, `select id, key_enc from signing_list_keys where current`).Scan(&id, &sealed)
	if err == nil {
		seedText, err := m.a.Vault.Open(sealed)
		if err != nil {
			return 0, nil, fmt.Errorf("open the publisher list key: %w", err)
		}
		seed, err := base64.StdEncoding.DecodeString(seedText)
		if err != nil || len(seed) != ed25519.SeedSize {
			return 0, nil, errors.New("the stored publisher list key is damaged")
		}
		return id, ed25519.NewKeyFromSeed(seed), nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return 0, nil, err
	}
	key := ed25519.NewKeyFromSeed(seed)
	sealed, err = m.a.Vault.Seal(base64.StdEncoding.EncodeToString(seed))
	if err != nil {
		return 0, nil, err
	}
	if err := tx.QueryRow(ctx, `insert into signing_list_keys(public_key, key_enc, current) values($1, $2, true) returning id`,
		[]byte(key.Public().(ed25519.PublicKey)), sealed).Scan(&id); err != nil {
		return 0, nil, err
	}
	return id, key, nil
}

// errStaleList: a different list was signed after the publishers passed to signedList were read.
var errStaleList = errors.New("a newer publisher list was signed meanwhile")

// signedList returns the signed list for these publishers: the last one issued when its content is the
// same, otherwise a new one with the next number. since is when the publishers were read (database time); if a
// list with other content was issued after that, the publishers may be out of date and errStaleList is returned
// instead of signing them as the newest list.
func (m *module) signedList(ctx context.Context, publishers []signingPublisher, since time.Time) (*signedPublisherList, error) {
	digest, err := publishersDigest(publishers)
	if err != nil {
		return nil, err
	}
	var out *signedPublisherList
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, int64(signingListLockID)); err != nil {
			return err
		}
		keyID, key, err := m.signingListKeyTx(ctx, tx)
		if err != nil {
			return err
		}
		pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
		var lastSeq, lastKey int64
		var lastDigest string
		var statement, signature []byte
		var lastAt time.Time
		err = tx.QueryRow(ctx, `select seq, key_id, digest, statement, signature, created_at from signing_lists order by seq desc limit 1`).
			Scan(&lastSeq, &lastKey, &lastDigest, &statement, &signature, &lastAt)
		switch {
		case err == nil && lastKey == keyID && lastDigest == digest:
			out = &signedPublisherList{Key: pub, Statement: base64.StdEncoding.EncodeToString(statement),
				Signature: base64.StdEncoding.EncodeToString(signature), Seq: lastSeq}
			return nil
		case err == nil && !since.IsZero() && lastAt.After(since):
			return errStaleList
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		// At least the current time in seconds: after the database is restored from a backup, the last number here
		// is lower than the one agents hold, and they refuse every list numbered below it.
		now := time.Now()
		seq := max(lastSeq+1, now.Unix())
		list, statement, signature, err := signPublisherList(key, seq, now, publishers)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into signing_lists(seq, key_id, digest, statement, signature) values($1, $2, $3, $4, $5)`,
			seq, keyID, digest, statement, signature); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `delete from signing_lists where seq <= $1`, seq-signingListsKept); err != nil {
			return err
		}
		out = list
		return nil
	})
	return out, err
}

// signPublisherList makes list number seq for these publishers.
func signPublisherList(key ed25519.PrivateKey, seq int64, at time.Time, publishers []signingPublisher) (*signedPublisherList, []byte, []byte, error) {
	pub := base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	if publishers == nil {
		publishers = []signingPublisher{}
	}
	statement, err := json.Marshal(signingListStatement{V: 1, Seq: seq, Key: pub, IssuedAt: at.UTC().Format(time.RFC3339),
		Publishers: publishers})
	if err != nil {
		return nil, nil, nil, err
	}
	signature := ed25519.Sign(key, signingListMessage(statement))
	return &signedPublisherList{Key: pub, Statement: base64.StdEncoding.EncodeToString(statement),
		Signature: base64.StdEncoding.EncodeToString(signature), Seq: seq}, statement, signature, nil
}

// signingListKeyFingerprint is how the list key is shown to people: hex SHA-256 of the public key.
func signingListKeyFingerprint(pubBase64 string) string {
	raw, err := base64.StdEncoding.DecodeString(pubBase64)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
