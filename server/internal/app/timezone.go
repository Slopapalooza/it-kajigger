package app

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"kajigger/internal/db"
)

// TimeZoneSetting reads the business time zone from the company setting ("timezone"; empty = UTC).
func (a *App) TimeZoneSetting(ctx context.Context) (string, error) {
	company := map[string]any{}
	if _, err := a.GetSetting(ctx, "company", &company); err != nil {
		return "", err
	}
	tz, _ := company["timezone"].(string)
	return strings.TrimSpace(tz), nil
}

// LoadTimeZone applies the company time zone to dates in SQL (each connection's TimeZone) and in Go (db.Location).
func (a *App) LoadTimeZone(ctx context.Context) error {
	name, err := a.TimeZoneSetting(ctx)
	if err != nil {
		return err
	}
	if name == db.TimeZoneName() {
		return nil // unchanged; checked when it was set
	}
	if err := db.ValidTimeZone(ctx, a.DB, name); err != nil {
		slog.Warn("ignoring the company time zone", "err", err)
		name = ""
	}
	db.SetTimeZone(name)
	return nil
}

// WatchTimeZone reloads the time zone every minute, so a change saved on another server instance applies here too.
func (a *App) WatchTimeZone(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := a.LoadTimeZone(ctx); err != nil {
				slog.Warn("reload time zone", "err", err)
			}
		}
	}
}
