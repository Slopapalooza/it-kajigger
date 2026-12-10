package app

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Logo is the company logo uploaded under Administration > Settings > Company. It is always a validated PNG or JPEG.
type Logo struct {
	Mime          string
	Data          []byte
	SHA256        string
	Width, Height int
	UpdatedAt     time.Time
}

// LogoPath is where the logo is served publicly (sign-in page, client portal, invoice and quote pages).
const LogoPath = "/api/v1/public/branding/logo"

// Logo returns the company logo, or nil when none is uploaded.
func (a *App) Logo(ctx context.Context) (*Logo, error) {
	l := &Logo{}
	err := a.DB.QueryRow(ctx, `select mime, data, sha256, width, height, updated_at from brand_assets where name = 'logo'`).
		Scan(&l.Mime, &l.Data, &l.SHA256, &l.Width, &l.Height, &l.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return l, nil
}

// LogoURL returns the site-relative URL of the logo with a version in the query (so it can be cached for long),
// or "" when no logo is uploaded.
func (a *App) LogoURL(ctx context.Context) string {
	var sha string
	if err := a.DB.QueryRow(ctx, `select sha256 from brand_assets where name = 'logo'`).Scan(&sha); err != nil || len(sha) < 12 {
		return ""
	}
	return LogoPath + "?v=" + sha[:12]
}
