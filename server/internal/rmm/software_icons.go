package rmm

// Program icons (docs/agent-protocol.md section 2.4, docs/software-icons.md). The software inventory names each
// program's icon by the SHA-256 of its PNG; the server asks the agent for the icons it does not have, checks and
// re-encodes what comes back, and serves them to the UI by hash.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	"image/draw"
	"image/png"
	"log/slog"
	"net/http"
	"regexp"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

const (
	// maxIconsPerRequest is how many icons one software_icons_wanted asks for; the next inventory asks for more.
	maxIconsPerRequest = 200
	// maxIconBytes is the largest PNG accepted from an agent (a 32 x 32 icon is usually 1 to 3 KB).
	maxIconBytes = 16 << 10
	// maxIconSide is the largest icon accepted, in pixels per side.
	maxIconSide = 64
)

var iconHashRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func validIconHash(h string) bool { return iconHashRe.MatchString(h) }

// requestSoftwareIcons asks an agent for the icons among hashes the server does not have yet.
func (m *module) requestSoftwareIcons(ctx context.Context, c *agentConn, hashes []string) {
	if len(hashes) == 0 || !c.approved || !c.caps["software_icons"] {
		return
	}
	rows, err := m.a.DB.Query(ctx, `select h from unnest($1::text[]) h
		where not exists (select 1 from software_icons i where i.hash = h) limit $2`, hashes, maxIconsPerRequest)
	if err != nil {
		slog.Warn("software icons: lookup failed", "device", c.deviceID, "err", err)
		return
	}
	var missing []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) == nil {
			missing = append(missing, h)
		}
	}
	rows.Close()
	if len(missing) == 0 {
		return
	}
	c.iconMu.Lock()
	if c.iconsWanted == nil || len(c.iconsWanted) > 4*maxIconsPerRequest {
		c.iconsWanted = map[string]bool{}
	}
	for _, h := range missing {
		c.iconsWanted[h] = true
	}
	c.iconMu.Unlock()
	c.push(map[string]any{"type": "software_icons_wanted", "hashes": missing})
}

// onSoftwareIcons stores icons an agent sent. Only icons this connection was asked for are taken, each must match
// its hash, decode as a small PNG, and is re-encoded here so nothing but pixels is kept.
func (m *module) onSoftwareIcons(ctx context.Context, c *agentConn, raw []byte) error {
	var in struct {
		Items []struct {
			Hash string `json:"hash"`
			PNG  string `json:"png"`
		} `json:"items"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	stored := 0
	for _, it := range in.Items {
		c.iconMu.Lock()
		wanted := c.iconsWanted[it.Hash]
		delete(c.iconsWanted, it.Hash)
		c.iconMu.Unlock()
		if !wanted {
			continue
		}
		clean, err := cleanIcon(it.Hash, it.PNG)
		if err != nil {
			slog.Warn("software icon refused", "device", c.deviceID, "hash", it.Hash, "err", err)
			continue
		}
		if _, err := m.a.DB.Exec(ctx, `insert into software_icons(hash, png) values ($1, $2) on conflict do nothing`, it.Hash, clean); err != nil {
			return err
		}
		stored++
	}
	if stored > 0 {
		slog.Info("software icons stored", "device", c.deviceID, "count", stored)
	}
	return nil
}

// cleanIcon checks an uploaded icon against its hash and limits, and returns it re-encoded as a plain RGBA PNG.
func cleanIcon(hash, b64 string) ([]byte, error) {
	if !validIconHash(hash) {
		return nil, httpx.BadRequest("bad hash")
	}
	if base64.StdEncoding.DecodedLen(len(b64)) > maxIconBytes+3 {
		return nil, httpx.BadRequest("icon too large")
	}
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, httpx.BadRequest("icon is not base64")
	}
	if len(data) > maxIconBytes {
		return nil, httpx.BadRequest("icon too large")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != hash {
		return nil, httpx.BadRequest("icon does not match its hash")
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, httpx.BadRequest("icon is not a PNG")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > maxIconSide || cfg.Height > maxIconSide {
		return nil, httpx.BadRequest("icon size out of range")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, httpx.BadRequest("icon is not a PNG")
	}
	rgba := image.NewNRGBA(image.Rect(0, 0, cfg.Width, cfg.Height))
	draw.Draw(rgba, rgba.Bounds(), img, img.Bounds().Min, draw.Src)
	var out bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&out, rgba); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// GET /rmm/software-icons/{hash}: one program icon as PNG. A technician limited to some clients gets only icons
// seen on those clients' devices.
func (m *module) getSoftwareIcon(w http.ResponseWriter, r *http.Request) error {
	hash := chi.URLParam(r, "hash")
	if !validIconHash(hash) {
		return httpx.NotFound("icon")
	}
	var data []byte
	err := m.a.DB.QueryRow(r.Context(), `select i.png from software_icons i where i.hash = $1
		and ($2::bigint[] is null or exists (select 1 from device_software s join devices d on d.id = s.device_id
			where s.icon_hash = i.hash and d.client_id = any($2)))`, hash, access.Clients(r)).Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("icon")
	}
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "image/png")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'")
	// The address is the content's hash, so the icon never changes.
	h.Set("Cache-Control", "private, max-age=31536000, immutable")
	_, _ = w.Write(data)
	return nil
}

// pruneSoftwareIcons deletes icons no device lists any more.
func (m *module) pruneSoftwareIcons(ctx context.Context) {
	_, _ = m.a.DB.Exec(ctx, `delete from software_icons i where i.created_at < now() - interval '1 day'
		and not exists (select 1 from device_software s where s.icon_hash = i.hash)`)
}
