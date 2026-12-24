package rmm

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/httpx"
)

// Credentials for the module's reports.
//
// The module posts its reports (heartbeat, audit/conn, audit/file, audit/chat) to the "api" address its agent
// configures, with no credential of its own: the body names only the module's ID. So that nobody who merely
// knows a module ID can end, fill, or annotate its sessions, each device is given its own report address,
//
//	<public URL>/remote/v1/d/<device id>.<MAC>/api/...
//
// where MAC is an HMAC-SHA256 of the device ID under a key only the server holds. The address reaches the
// agent in its policy over the agent's own authenticated connection, and the agent hands it to the module.
// A report is acted on only when the MAC checks out and the module ID in its body is the one that device's
// agent reported (or armed a session with). Reports to the old address without a credential are refused.
//
// What this does not stop: someone who can read the module's configuration on the device itself (a local
// administrator) can send reports for that one device.

const (
	remoteReportKeySecret = "remote.report_key" // sealed HMAC key; never returned
	remoteReportKeyLock   = 727277              // advisory lock: one server creates the key
	remoteReportMACBytes  = 18                  // 24 characters of base64url
	// remoteReportsPerMinute bounds the connection reports one device may post (a few per connection), and
	// separately its file transfer and chat reports. Each kind has its own count, so a flood of file or chat
	// reports cannot crowd out the connection reports.
	remoteReportsPerMinute = 120
	// remoteHeartbeatsPerMinute bounds one device's heartbeats, which have a count of their own: their answer is
	// what closes the connections of a session that is over, so no other report may use up their allowance. The
	// module sends one every 3 seconds while it has a connection (20 a minute).
	remoteHeartbeatsPerMinute = 40
	// remoteRefusalsPerMinute bounds answers to requests without a valid credential, per source address.
	remoteRefusalsPerMinute = 30
)

// remoteReportKey returns the HMAC key, creating it on first use.
func (m *module) remoteReportKey(ctx context.Context) ([]byte, error) {
	m.reportAuth.mu.Lock()
	key := m.reportAuth.key
	m.reportAuth.mu.Unlock()
	if key != nil {
		return key, nil
	}
	load := func() ([]byte, error) {
		stored, err := m.a.GetSecret(ctx, remoteReportKeySecret)
		if err != nil || stored == "" {
			return nil, err
		}
		key, err := base64.StdEncoding.DecodeString(stored)
		if err != nil {
			return nil, fmt.Errorf("remote access report key: %w", errRemoteStored)
		}
		return key, nil
	}
	key, err := load()
	if err != nil {
		return nil, err
	}
	if key == nil {
		conn, err := m.a.DB.Acquire(ctx)
		if err != nil {
			return nil, err
		}
		defer conn.Release()
		if _, err := conn.Exec(ctx, `select pg_advisory_lock($1)`, int64(remoteReportKeyLock)); err != nil {
			return nil, err
		}
		defer conn.Exec(context.Background(), `select pg_advisory_unlock($1)`, int64(remoteReportKeyLock))
		if key, err = load(); err != nil {
			return nil, err
		}
		if key == nil {
			key = make([]byte, 32)
			if _, err := rand.Read(key); err != nil {
				return nil, err
			}
			if err := m.a.SetSecret(ctx, remoteReportKeySecret, base64.StdEncoding.EncodeToString(key)); err != nil {
				return nil, err
			}
			slog.Info("created the remote access report key")
		}
	}
	m.reportAuth.mu.Lock()
	m.reportAuth.key = key
	m.reportAuth.mu.Unlock()
	return key, nil
}

// remoteReportMAC is the credential part of a device's report address.
func remoteReportMAC(key []byte, deviceID int64) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("itkj-remote-report-v1:" + strconv.FormatInt(deviceID, 10)))
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:remoteReportMACBytes])
}

// remoteReportCredential is "<device id>.<MAC>".
func remoteReportCredential(key []byte, deviceID int64) string {
	return strconv.FormatInt(deviceID, 10) + "." + remoteReportMAC(key, deviceID)
}

// checkRemoteReportCredential returns the device a credential belongs to.
func checkRemoteReportCredential(key []byte, credential string) (int64, bool) {
	idText, mac, ok := strings.Cut(credential, ".")
	if !ok || len(idText) > 19 || len(mac) > 64 {
		return 0, false
	}
	deviceID, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || deviceID <= 0 || strconv.FormatInt(deviceID, 10) != idText {
		return 0, false
	}
	if !hmac.Equal([]byte(mac), []byte(remoteReportMAC(key, deviceID))) {
		return 0, false
	}
	return deviceID, true
}

// remoteReportURL is the address a device's module reports to.
func (m *module) remoteReportURL(ctx context.Context, deviceID int64) (string, error) {
	key, err := m.remoteReportKey(ctx)
	if err != nil {
		return "", err
	}
	return m.a.PublicURL() + "/remote/v1/d/" + remoteReportCredential(key, deviceID), nil
}

// minuteCounter is a fixed-window rate limit: at most n events per key per minute.
type minuteCounter struct {
	mu     sync.Mutex
	window time.Time
	counts map[string]int
}

func (c *minuteCounter) allow(key string, n int, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w := now.Truncate(time.Minute); !w.Equal(c.window) || c.counts == nil {
		c.window, c.counts = w, map[string]int{}
	}
	c.counts[key]++
	return c.counts[key] <= n
}

// remoteReportAuthState is the module's part of this file.
type remoteReportAuthState struct {
	mu       sync.Mutex
	key      []byte
	devices  minuteCounter
	refusals minuteCounter
	unknown  unknownConns // connections the module lists that belong to no live session (remoteHeartbeat)
}

// reportLimitFor is the count a report is limited by, and its limit: heartbeats, connection reports, and the
// rest (file transfer and chat) each have their own, per device or support request (who).
func reportLimitFor(r *http.Request, who string) (key string, limit int) {
	switch path := r.URL.Path; {
	case strings.HasSuffix(path, "/heartbeat"):
		return "heartbeat:" + who, remoteHeartbeatsPerMinute
	case strings.HasSuffix(path, "/audit/conn"):
		return who, remoteReportsPerMinute
	default:
		return "other:" + who, remoteReportsPerMinute
	}
}

// remoteReportRefused answers a report that is not acted on.
func remoteReportRefused(w http.ResponseWriter, status int, message string) {
	httpx.JSON(w, status, map[string]any{"error": message})
}

// withRemoteReportCredential checks the credential in the address and the module ID in the body before the
// report reaches its handler. A report with a valid credential whose module ID is not that device's is
// answered as handled (so the module does not resend it) and ignored.
func (m *module) withRemoteReportCredential(next func(w http.ResponseWriter, r *http.Request) error, ignored func(w http.ResponseWriter)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		now := time.Now()
		key, err := m.remoteReportKey(r.Context())
		if err != nil {
			slog.Error("remote access report key", "err", err)
			remoteReportRefused(w, http.StatusServiceUnavailable, "Reports cannot be checked right now.")
			return
		}
		deviceID, ok := checkRemoteReportCredential(key, chi.URLParam(r, "credential"))
		if !ok {
			if m.reportAuth.refusals.allow(clientAddress(r), remoteRefusalsPerMinute, now) {
				remoteReportRefused(w, http.StatusUnauthorized, "This report address is not valid.")
			} else {
				remoteReportRefused(w, http.StatusTooManyRequests, "Too many requests.")
			}
			return
		}
		if key, limit := reportLimitFor(r, strconv.FormatInt(deviceID, 10)); !m.reportAuth.devices.allow(key, limit, now) {
			w.Header().Set("Retry-After", "60")
			remoteReportRefused(w, http.StatusTooManyRequests, "Too many reports from this device.")
			return
		}
		body, err := readRemoteReport(w, r)
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		var l looseJSON
		_ = json.Unmarshal(body, &l)
		moduleID := digitsOnly(l.text("id"))
		if moduleID != "" {
			var mine bool
			err := m.a.DB.QueryRow(r.Context(), `select exists(select 1 from devices d where d.id = $1
					and (regexp_replace(coalesce(d.remote ->> 'id', ''), '\D', '', 'g') = $2
						or exists(select 1 from remote_sessions s where s.device_id = d.id and s.module_id = $2)))`,
				deviceID, moduleID).Scan(&mine)
			if err != nil {
				httpx.Fail(w, r, err)
				return
			}
			if !mine {
				slog.Warn("ignored a remote access report for another module", "device", deviceID, "module", moduleID)
				ignored(w)
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		// The handlers act only on sessions of this device (remoteModuleMatch).
		r = r.WithContext(context.WithValue(r.Context(), reportDeviceKey{}, deviceID))
		httpx.H(next).ServeHTTP(w, r)
	}
}

// remoteReportWithoutCredential answers the old report address, which carries no credential.
func (m *module) remoteReportWithoutCredential(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, remoteReportLimit))
	if !m.reportAuth.refusals.allow(clientAddress(r), remoteRefusalsPerMinute, time.Now()) {
		remoteReportRefused(w, http.StatusTooManyRequests, "Too many requests.")
		return
	}
	remoteReportRefused(w, http.StatusUnauthorized, "Reports need the device's own report address; the agent sets it when it next applies its policy.")
}

// clientAddress is the request's source address for rate limits.
func clientAddress(r *http.Request) string { return httpx.ClientIP(r) }
