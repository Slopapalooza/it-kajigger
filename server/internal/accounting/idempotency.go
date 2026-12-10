package accounting

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// A record key names what one push sends: the record, and for records that change (invoices, bills) a hash of
// their content. The QuickBooks Online and Xero clients turn it into a request id or Idempotency-Key for every
// write, so when a create succeeds remotely but the answer is lost (a timeout, a 5xx after the commit), the retry
// returns the record made the first time instead of making a second one. Edited content gets a new key.
type recordKey struct{}

func withRecordKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, recordKey{}, key)
}

// requestKey is the key for one request of a record's push: a push can make several writes (a customer, then
// the invoice), and each needs its own key. max is the remote's length limit.
func requestKey(ctx context.Context, method, path string, max int) string {
	k, _ := ctx.Value(recordKey{}).(string)
	if k == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(k + "|" + method + "|" + path))
	out := "kj" + hex.EncodeToString(sum[:])
	if len(out) > max {
		out = out[:max]
	}
	return out
}
