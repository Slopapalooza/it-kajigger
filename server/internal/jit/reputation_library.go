package jit

import (
	"context"

	"kajigger/internal/app"
)

// The file library (rmm, docs/plans/file-library.md) looks up the SHA-256 of each version it stores with the same
// VirusTotal settings, quota, and cache as admin access (Administration › Settings › VirusTotal). Only the hash is
// sent, as for admin access; never the file or its name.

// ReputationOn reports whether VirusTotal lookups are on (turned on, with a key).
func ReputationOn(ctx context.Context, a *app.App) bool {
	_, on := get(a).vtConfig(ctx)
	return on
}

// HashReputation returns a digest's reputation: from the cache while it is fresh (unless force), otherwise from
// VirusTotal within the quota. userID is the technician who asked for a fresh lookup (0 for an upload), whose
// lookups count against their own daily cap. A lookup that cannot run now (quota, network) is queued, and the cache
// has its answer later. The state is "not_configured" when lookups are off.
func HashReputation(ctx context.Context, a *app.App, sum string, force bool, userID int64) Reputation {
	return get(a).lookup(ctx, sum, force, vtScope{UserID: userID})
}

// CachedHashReputation returns the stored reputation of a digest without any lookup; ok is false when none is stored.
func CachedHashReputation(ctx context.Context, a *app.App, sum string) (Reputation, bool) {
	return get(a).cachedReputation(ctx, sum)
}

// Flagged reports whether any engine called the file malicious or suspicious.
func (r Reputation) Flagged() bool {
	return r.State == "found" && (r.Malicious > 0 || r.Suspicious > 0)
}
