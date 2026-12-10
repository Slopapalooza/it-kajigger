package rmm

// Desktop previews (docs/agent-protocol.md section 13): when a device's policy turns them on, its agent sends a small
// picture of the console session's screen every few minutes, and one more when a technician asks for it. The server
// keeps the newest few per device (the policy's "keep"), none older than the data retention setting (24 hours by
// default), and deletes all of a device's as soon as its policy turns previews off. Seeing them needs the
// desktop_preview.view permission; the first view of a device's previews by a technician in each quarter hour goes to
// the audit log, and so does every "Capture now".

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

const (
	previewMaxBytes     = 1 << 20          // the JPEG as the agent sends it
	previewMaxWidth     = 4096             // anything larger is refused before it is decoded
	previewMaxHeight    = 4096             //
	previewQuality      = 80               // the server re-encodes every picture (below)
	previewMaxKeep      = 12               // upper bound of the policy's "keep"
	previewAuditEvery   = 15 * time.Minute // one audit entry per technician and device in this time
	previewRequestGap   = 10 * time.Second // between two "Capture now" for one device
	previewRequestTTL   = 90 * time.Second // a request not answered by then is forgotten
	previewMinInterval  = 2
	previewMaxInterval  = 60
	previewDefaultEvery = 5
)

// DesktopPreviewPolicy is the policy's desktop_preview section. Read it through resolved().
type DesktopPreviewPolicy struct {
	Enabled         bool `json:"enabled"`
	IntervalMinutes int  `json:"interval_minutes"`
	NotifyUser      bool `json:"notify_user"` // the tray tells the signed-in user
	Keep            int  `json:"keep"`        // previews kept per device (server only)
}

// resolved fills in the defaults: off, every 5 minutes, no notice, keep 1.
func (p DesktopPreviewPolicy) resolved() DesktopPreviewPolicy {
	if p.IntervalMinutes == 0 {
		p.IntervalMinutes = previewDefaultEvery
	}
	p.IntervalMinutes = min(max(p.IntervalMinutes, previewMinInterval), previewMaxInterval)
	p.Keep = min(max(p.Keep, 1), previewMaxKeep)
	return p
}

// validate refuses values the editor would not produce, so a saved policy always means what it says.
func (p DesktopPreviewPolicy) validate() error {
	if p.IntervalMinutes != 0 && (p.IntervalMinutes < previewMinInterval || p.IntervalMinutes > previewMaxInterval) {
		return httpx.BadRequest(fmt.Sprintf("desktop previews: the interval must be between %d and %d minutes", previewMinInterval, previewMaxInterval))
	}
	if p.Keep != 0 && (p.Keep < 1 || p.Keep > previewMaxKeep) {
		return httpx.BadRequest(fmt.Sprintf("desktop previews: keep between 1 and %d previews", previewMaxKeep))
	}
	return nil
}

// agentSection is what the agent is sent, or nil when previews are off (so a policy without them sends the agent
// exactly what it sent before previews existed).
func (p DesktopPreviewPolicy) agentSection() map[string]any {
	r := p.resolved()
	if !r.Enabled {
		return nil
	}
	return map[string]any{"enabled": true, "interval_minutes": r.IntervalMinutes, "notify_user": r.NotifyUser}
}

// previewMemory is what the server remembers between requests: when each technician last had a view audited, and
// the "Capture now" requests waiting for an answer.
type previewMemory struct {
	mu       sync.Mutex
	viewed   map[[2]int64]time.Time // (user, device) -> last audited view
	requests map[int64]previewRequest
	pictures map[int64]time.Time // device -> when its last picture was taken in
}

// previewPictureGap is the least time between two pictures a device sends unasked. Policies take one every 2 minutes
// at most, so only a broken or hostile agent comes closer, and every picture costs a decode and re-encode here.
const previewPictureGap = 30 * time.Second

// takePicture reports whether a picture from the device is processed now; one asked for with "Capture now" always is.
func (p *previewMemory) takePicture(deviceID int64, requested bool, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if last, ok := p.pictures[deviceID]; ok && !requested && now.Sub(last) < previewPictureGap {
		return false
	}
	p.pictures[deviceID] = now
	return true
}

type previewRequest struct {
	id     string
	userID int64
	at     time.Time
}

var previews = &previewMemory{viewed: map[[2]int64]time.Time{}, requests: map[int64]previewRequest{}, pictures: map[int64]time.Time{}}

// shouldAudit reports whether this view gets an audit entry, and records it when it does.
func (p *previewMemory) shouldAudit(userID, deviceID int64, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := [2]int64{userID, deviceID}
	if last, ok := p.viewed[key]; ok && now.Sub(last) < previewAuditEvery {
		return false
	}
	p.viewed[key] = now
	if len(p.viewed) > 10000 {
		for k, t := range p.viewed {
			if now.Sub(t) >= previewAuditEvery {
				delete(p.viewed, k)
			}
		}
	}
	return true
}

// startRequest records a "Capture now" unless one for the device is too recent.
func (p *previewMemory) startRequest(deviceID, userID int64, now time.Time) (previewRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if last, ok := p.requests[deviceID]; ok && now.Sub(last.at) < previewRequestGap {
		return previewRequest{}, false
	}
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	req := previewRequest{id: hex.EncodeToString(b), userID: userID, at: now}
	p.requests[deviceID] = req
	return req, true
}

// pending returns the device's unanswered request, if any.
func (p *previewMemory) pending(deviceID int64, now time.Time) (previewRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.requests[deviceID]
	if ok && now.Sub(req.at) >= previewRequestTTL {
		delete(p.requests, deviceID)
		return previewRequest{}, false
	}
	return req, ok
}

// finishRequest matches an answer to the device's request and forgets it. It returns who asked (0 for a scheduled
// preview or an answer to an older request).
func (p *previewMemory) finishRequest(deviceID int64, requestID string) int64 {
	if requestID == "" {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	req, ok := p.requests[deviceID]
	if !ok || req.id != requestID {
		return 0
	}
	delete(p.requests, deviceID)
	return req.userID
}

var previewStatuses = map[string]bool{"ok": true, "no_user": true, "locked": true, "disabled": true, "failed": true}

// previewFrame is the agent's desktop_preview message.
type previewFrame struct {
	RequestID  string `json:"request_id"`
	Status     string `json:"status"`
	CapturedAt string `json:"captured_at"`
	User       string `json:"user"`
	Image      string `json:"image"`
	Error      string `json:"error"`
}

// reencodePreview checks that data is a JPEG of a sensible size and encodes it again, so what technicians' browsers
// decode was produced by this server, never by the device.
func reencodePreview(data []byte) ([]byte, int, int, error) {
	if len(data) > previewMaxBytes {
		return nil, 0, 0, errors.New("the picture is larger than 1 MiB")
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || format != "jpeg" {
		return nil, 0, 0, errors.New("the picture is not a JPEG")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > previewMaxWidth || cfg.Height > previewMaxHeight {
		return nil, 0, 0, fmt.Errorf("the picture is %d x %d pixels, which is not accepted", cfg.Width, cfg.Height)
	}
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, 0, 0, errors.New("the picture could not be decoded")
	}
	var out bytes.Buffer
	if err := jpeg.Encode(&out, img, &jpeg.Options{Quality: previewQuality}); err != nil {
		return nil, 0, 0, err
	}
	b := img.Bounds()
	return out.Bytes(), b.Dx(), b.Dy(), nil
}

// previewTime is when the agent says it took the picture, unless that is implausible.
func previewTime(s string, now time.Time) time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.After(now.Add(time.Minute)) || t.Before(now.Add(-10*time.Minute)) {
		return now
	}
	return t
}

// previewText makes agent text safe to store and show: valid UTF-8, no control characters, at most n characters.
func previewText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	if r := []rune(s); len(r) > n {
		s = strings.TrimSpace(string(r[:n]))
	}
	return s
}

// onDesktopPreview stores a desktop_preview frame from an agent.
func (m *module) onDesktopPreview(ctx context.Context, c *agentConn, raw []byte) error {
	var in previewFrame
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	now := time.Now()
	status := in.Status
	if !previewStatuses[status] {
		status = "failed"
	}
	user, message := previewText(in.User, 200), previewText(in.Error, 300)
	requestedBy := previews.finishRequest(c.deviceID, in.RequestID)

	ep, err := m.resolvePolicy(ctx, c.deviceID)
	if err != nil {
		return err
	}
	dp := ep.Cfg.DesktopPreview.resolved()
	if !dp.Enabled {
		// The agent had not heard yet, or answered a request with "disabled". Nothing is kept either way.
		return m.clearPreviews(ctx, c.deviceID)
	}
	if status == "ok" && !previews.takePicture(c.deviceID, requestedBy > 0, now) {
		return nil // too soon after the last one; dropped before any decoding
	}
	if status == "ok" {
		var data []byte
		if len(in.Image) > base64.StdEncoding.EncodedLen(previewMaxBytes) {
			err = errors.New("the picture is larger than 1 MiB")
		} else {
			data, err = base64.StdEncoding.DecodeString(in.Image)
		}
		var img []byte
		var w, h int
		if err == nil {
			img, w, h, err = reencodePreview(data)
		}
		if err != nil {
			status, message = "failed", "The server could not use the picture: "+err.Error()
		} else {
			var by *int64
			if requestedBy > 0 {
				by = &requestedBy
			}
			err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `insert into device_previews(device_id, captured_at, width, height, user_name, image, requested_by)
					values($1,$2,$3,$4,$5,$6,$7)`, c.deviceID, previewTime(in.CapturedAt, now), w, h, user, img, by); err != nil {
					return err
				}
				// Only the newest few are kept.
				_, err := tx.Exec(ctx, `delete from device_previews where device_id = $1 and id not in
					(select id from device_previews where device_id = $1 order by captured_at desc, id desc limit $2)`, c.deviceID, dp.Keep)
				return err
			})
			if err != nil {
				return err
			}
		}
	}
	_, err = m.a.DB.Exec(ctx, `insert into device_preview_state(device_id, status, message, user_name, reported_at)
		values($1,$2,$3,$4,now())
		on conflict (device_id) do update set status = excluded.status, message = excluded.message,
			user_name = excluded.user_name, reported_at = excluded.reported_at`, c.deviceID, status, message, user)
	return err
}

// clearPreviews deletes everything kept for a device's previews.
func (m *module) clearPreviews(ctx context.Context, deviceID int64) error {
	if _, err := m.a.DB.Exec(ctx, `delete from device_previews where device_id = $1`, deviceID); err != nil {
		return err
	}
	_, err := m.a.DB.Exec(ctx, `delete from device_preview_state where device_id = $1`, deviceID)
	return err
}

// sweepPreviews deletes previews past their retention and those of devices whose policy no longer takes them. It
// runs after every policy change and every hour.
func (m *module) sweepPreviews(ctx context.Context) {
	if _, err := m.a.DB.Exec(ctx, `delete from device_previews where received_at < now() - make_interval(secs => $1)`,
		m.previewRetention(ctx).Seconds()); err != nil {
		slog.Warn("prune desktop previews", "err", err)
		return
	}
	rows, err := m.a.DB.Query(ctx, `select device_id from device_previews union select device_id from device_preview_state`)
	if err != nil {
		slog.Warn("list desktop previews", "err", err)
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return
	}
	for _, id := range ids {
		ep, err := m.resolvePolicy(ctx, id)
		if err != nil || ep.Cfg.DesktopPreview.resolved().Enabled {
			continue
		}
		if err := m.clearPreviews(ctx, id); err != nil {
			slog.Warn("clear desktop previews", "device", id, "err", err)
		}
	}
}

// previewDevice loads what the preview endpoints need about a device and its policy.
func (m *module) previewDevice(ctx context.Context, id int64) (clientID int64, host string, dp DesktopPreviewPolicy, err error) {
	err = m.a.DB.QueryRow(ctx, `select client_id, coalesce(nullif(display_name, ''), hostname) from devices where id = $1`, id).Scan(&clientID, &host)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, "", dp, httpx.NotFound("device")
	}
	if err != nil {
		return 0, "", dp, err
	}
	ep, err := m.resolvePolicy(ctx, id)
	if err != nil {
		return 0, "", dp, err
	}
	return clientID, host, ep.Cfg.DesktopPreview.resolved(), nil
}

// GET /rmm/devices/{id}/desktop-preview: whether previews are on, what the agent last found, and the previews kept
// (without the pictures).
func (m *module) getDesktopPreview(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	_, _, dp, err := m.previewDevice(ctx, id)
	if err != nil {
		return err
	}
	out := map[string]any{"enabled": dp.Enabled, "interval_minutes": dp.IntervalMinutes, "notify_user": dp.NotifyUser, "keep": dp.Keep,
		"online": false, "supported": nil, "agent_version": nil, "state": nil, "items": []any{}, "pending_since": nil}
	out["retention_hours"] = int(m.previewRetention(ctx).Hours())
	if c := m.hub.get(id); c != nil {
		out["online"] = true
		out["supported"] = c.caps["desktop_preview"]
		out["agent_version"] = c.version
	}
	if !dp.Enabled {
		// The policy turned previews off: nothing is kept.
		if err := m.clearPreviews(ctx, id); err != nil {
			return err
		}
		httpx.OK(w, out)
		return nil
	}
	items, err := m.a.QueryMaps(ctx, `select p.id, p.captured_at, p.received_at, p.width, p.height, p.user_name as user,
			u.name as requested_by_name
		from device_previews p left join users u on u.id = p.requested_by
		where p.device_id = $1 and p.received_at > now() - make_interval(secs => $2)
		order by p.captured_at desc, p.id desc limit $3`, id, m.previewRetention(ctx).Seconds(), previewMaxKeep)
	if err != nil {
		return err
	}
	out["items"] = items
	state, err := m.a.QueryMap(ctx, `select status, message, user_name as user, reported_at from device_preview_state where device_id = $1`, id)
	if err == nil {
		out["state"] = state
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if req, ok := previews.pending(id, time.Now()); ok {
		out["pending_since"] = req.at.UTC()
	}
	httpx.OK(w, out)
	return nil
}

// GET /rmm/devices/{id}/desktop-preview/{pid}/image: one picture.
func (m *module) desktopPreviewImage(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	pid, err := httpx.ID(r, "pid")
	if err != nil {
		return err
	}
	ctx := r.Context()
	clientID, host, dp, err := m.previewDevice(ctx, id)
	if err != nil {
		return err
	}
	if !dp.Enabled {
		if err := m.clearPreviews(ctx, id); err != nil {
			return err
		}
		return httpx.NotFound("preview")
	}
	var img []byte
	var captured time.Time
	err = m.a.DB.QueryRow(ctx, `select image, captured_at from device_previews
		where id = $1 and device_id = $2 and received_at > now() - make_interval(secs => $3)`, pid, id, m.previewRetention(ctx).Seconds()).Scan(&img, &captured)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("preview")
	}
	if err != nil {
		return err
	}
	if u := auth.From(ctx); u != nil && previews.shouldAudit(u.ID, id, time.Now()) {
		m.a.Audit(r, "desktop_preview.view", "device", id, clientID, "Viewed the desktop preview of "+host+" taken "+captured.UTC().Format("2006-01-02 15:04 UTC"))
	}
	h := w.Header()
	h.Set("Content-Type", "image/jpeg")
	// Pictures of someone's screen are never kept in a browser's disk cache or a shared cache.
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'")
	_, _ = w.Write(img)
	return nil
}

// POST /rmm/devices/{id}/desktop-preview/capture: "Capture now".
func (m *module) captureDesktopPreview(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	clientID, host, dp, err := m.previewDevice(ctx, id)
	if err != nil {
		return err
	}
	if !dp.Enabled {
		return httpx.BadRequest("desktop previews are off in this device's policy")
	}
	c := m.hub.get(id)
	switch {
	case c == nil:
		return httpx.Conflict("the device is offline")
	case !c.approved:
		return httpx.Conflict("the device is waiting for approval")
	case !c.caps["desktop_preview"]:
		return httpx.Conflict("the agent on this device (" + nonEmpty(c.version, "an older version") + ") cannot take desktop previews; update it first")
	}
	var userID int64
	if u := auth.From(ctx); u != nil {
		userID = u.ID
	}
	now := time.Now()
	req, ok := previews.startRequest(id, userID, now)
	if !ok {
		return &httpx.Error{Status: http.StatusTooManyRequests, Message: "a preview was asked for a moment ago; wait a few seconds"}
	}
	if !c.push(map[string]any{"type": "desktop_preview_request", "request_id": req.id}) {
		previews.finishRequest(id, req.id)
		return httpx.Conflict("the device's connection is busy; try again")
	}
	m.a.Audit(r, "desktop_preview.capture", "device", id, clientID, "Asked for a desktop preview of "+host)
	httpx.OK(w, map[string]any{"request_id": req.id, "requested_at": now.UTC()})
	return nil
}
