package update

import (
	"context"
	"time"

	"kajigger/internal/app"
)

// For the integration tests, which are outside the package because they mount other modules, too.

// Tick is one pass of the run watcher.
func Tick(ctx context.Context, a *app.App) { (&module{a: a}).tick(ctx) }

// SetSettleTimeout changes how long an install waits for running work, and returns a function that puts it back.
func SetSettleTimeout(d time.Duration) (restore func()) {
	old := settleTimeout
	settleTimeout = d
	return func() { settleTimeout = old }
}
