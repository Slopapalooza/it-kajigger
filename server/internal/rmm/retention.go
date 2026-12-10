package rmm

import (
	"context"
	"time"

	"kajigger/internal/retention"
)

// previewRetention is how long desktop previews are kept and served (Settings > Data retention). It is never
// zero or less: the sweep deletes everything older than it.
func (m *module) previewRetention(ctx context.Context) time.Duration {
	if d := retention.Period(ctx, m.a, retention.Previews); d >= time.Hour {
		return d
	}
	return 24 * time.Hour
}

// retentionDays is a period in days (Settings > Data retention) for a page to show; 0 is forever.
func (m *module) retentionDays(ctx context.Context, key string) int {
	return int(retention.Period(ctx, m.a, key) / (24 * time.Hour))
}
