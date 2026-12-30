// Package jit implements the server side of just-in-time admin (docs/jit-admin.md): broker registration and
// envelopes, signed policy bundles and grants, policy evaluation with a decision trace, requests and decisions,
// leases, Technician Mode, QR sign-in, emergency controls, and the hash-chained JIT event trail.
//
// The package never imports rmm. The agent gateway hands it jit_up frames (HandleUp) and connection events
// (AgentConnected), and gives it the hub, alerts, and notifications through SetHooks.
package jit

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Alert is what the package asks the RMM alert path to open.
type Alert struct {
	DeviceID int64
	Key      string // unique per device while open
	Kind     string
	Severity string // minor | moderate | major | critical
	Title    string
	Message  string
	Data     any
	Notify   bool
}

// Notice is a technician notification through the configured channels.
type Notice struct {
	Severity string // minor | moderate | major | critical
	Title    string
	Message  string
	Device   string
	ClientID int64
	DeviceID int64
	Link     string // path below the public URL
}

// Hooks connect the package to the agent hub and the alert and notification path. Every field may be nil (tests,
// route-table checks); the package then skips that effect.
type Hooks struct {
	// Send queues {"type": "jit_down", "payload": payload} for a connected device; false when it is offline.
	Send   func(deviceID int64, payload any) bool
	Online func(deviceID int64) bool
	// RaiseAlert opens the alert, or replaces an open alert for the device and key that is less severe, in one
	// transaction (review W1T3d2-L2); an open alert at the same or a higher severity is left as it is. It does nothing
	// while the device is in maintenance mode or not approved. True when an alert was opened.
	RaiseAlert   func(ctx context.Context, a Alert) bool
	ResolveAlert func(ctx context.Context, deviceID int64, key, note string)
	Notify       func(n Notice)
	// PolicyJIT reports the device's effective RMM policy "jit" key: whether the module is installed, whether it offers
	// QR sign-in, and whether the native route is on. Without it (or when it fails) the policy is unknown: see
	// adminAccessOff.
	PolicyJIT func(ctx context.Context, deviceID int64) (JITPolicy, error)
}

// JITPolicy is a device's effective RMM policy "jit" key (docs/agent-protocol.md section 14).
type JITPolicy struct {
	Enabled bool // the module is installed
	QRLogin bool // the QR sign-in tile is registered
	// NativeUAC turns the native route on (D27, default off): the installer registers the elevation provider only then.
	NativeUAC bool
}

// PushNotifier delivers mobile push notifications. The mobile app is a later phase: the default does nothing.
// A push carries only opaque routing information, never a grant or a command line (design 10.3).
type PushNotifier interface {
	RequestWaiting(ctx context.Context, clientID, requestID int64) error
}

type noopPush struct{}

func (noopPush) RequestWaiting(context.Context, int64, int64) error { return nil }

var (
	hooksMu sync.RWMutex
	hooks   Hooks
)

// SetHooks installs the agent hub, alert, and notification hooks (called by the RMM module at startup).
func SetHooks(h Hooks) {
	hooksMu.Lock()
	hooks = h
	hooksMu.Unlock()
}

func getHooks() Hooks {
	hooksMu.RLock()
	defer hooksMu.RUnlock()
	return hooks
}

type module struct {
	a      *app.App
	issuer *Issuer
	push   PushNotifier
	keys   keyCache

	mu             sync.Mutex
	lastResend     map[int64]time.Time    // device -> when its policy bundle was last resent
	tooLargeAt     map[int64]time.Time    // device -> when its bundle was last too large to send (W1T3-N7)
	rateLogged     map[int64]time.Time    // device -> when a rate-limit event was last recorded
	dropNoted      map[int64]time.Time    // device -> when an envelope dropped over its rate was last recorded (B-29)
	buckets        map[string]*bucket     // "device/kind" -> envelope rate bucket
	eventBudgets   map[int64]*eventBudget // device -> today's broker event count and bytes (review B-24)
	bucketsSwept   time.Time
	windowsChecked time.Time            // rule windows were checked up to here
	alertCapAt     map[int64]time.Time  // device -> when the open-alert cap was last logged
	gaps           map[int64]gapNote    // device -> an open gap in its envelope sequence
	presence       map[int64]*presence  // device -> what its agent showed of itself to this server (noteConnected, presMu)
	inUseActed     map[string]time.Time // "device/lease" -> when the in-use pass last acted on it (revokedInUse)
	inUseHeld      map[string]time.Time // "device/lease" -> when its in-use alert first waited for a catch-up (alertHeld)
	offCursor      int64                // the admin-access-off pass continues after this device
	movedCursor    int64                // the client-change sweep (movedLeftovers) continues after this device

	presMu sync.Mutex // guards presence: taken for every frame an agent sends

	bgBundles, bgReputation, bgOff atomic.Bool // a background run is going
	remark                         atomic.Bool // a background mark failed: every bundle is marked on the next tick
}

var (
	instance *module
	once     sync.Once
)

func get(a *app.App) *module {
	once.Do(func() {
		instance = &module{a: a, push: noopPush{}, lastResend: map[int64]time.Time{}, rateLogged: map[int64]time.Time{}}
		instance.issuer = &Issuer{m: instance}
		labBuildsAllowed.Store(a.Cfg != nil && a.Cfg.JITAllowLabBrokers)
		if labBuildsAllowed.Load() {
			slog.Warn("jit: lab builds of the broker are allowed (KAJIGGER_JIT_ALLOW_LAB_BROKERS); only the lab server may run this way")
		}
	})
	return instance
}

// Mount registers the /jit routes (docs/api/jit.md).
func Mount(pub, priv chi.Router, a *app.App) {
	m := get(a)
	m.mountRoutes(priv)
	a.OnRestore("jit_policy", restorePolicies)
}

// StartWorkers runs expiry, presence, and policy distribution in the background.
func StartWorkers(ctx context.Context, a *app.App) {
	m := get(a)
	go m.runWorkers(ctx)
}

// send queues a jit_down control frame for a device.
func (m *module) send(deviceID int64, kind string, body any) bool {
	h := getHooks()
	if h.Send == nil {
		return false
	}
	return h.Send(deviceID, map[string]any{"kind": kind, "body": body})
}

func (m *module) online(deviceID int64) bool {
	h := getHooks()
	return h.Online != nil && h.Online(deviceID)
}

// maxOpenAlerts caps the JIT alerts open at once on one device, so a misbehaving endpoint cannot flood the alert list.
const maxOpenAlerts = 20

// endpointAlert reports whether an alert key is chosen by what an endpoint sends (event categories, lease IDs); only
// those count against the cap. Alerts the server raises on its own (key changes, presence, reputation) always open.
func endpointAlert(key string) bool {
	for _, p := range endpointAlertPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// endpointAlertPrefixes are the alert keys an endpoint's reports choose: event categories, and per lease the access
// incident, the disposal backlog, a native mismatch, and access in use after it was revoked (review W1T3d3-L2).
var endpointAlertPrefixes = []string{"jit:event:", "jit:lease:", "jit:disposal:", "jit:native-mismatch:", "jit:native-ungranted:",
	"jit:lease-unaccounted:", "jit:lease-revoked:"}

// securityAlertPrefixes are the endpoint-keyed alerts that are security signs: a different program ran as
// administrator, a credential left the broker without a grant, a lease nothing accounts for, access used after it was
// revoked. They, and every critical endpoint alert, never count against maxOpenAlerts, so minor alerts (a disposal
// backlog) cannot crowd them out (review V2); they are bounded on their own by maxOpenSecurityAlerts.
var securityAlertPrefixes = []string{"jit:native-mismatch:", "jit:native-ungranted:", "jit:lease-unaccounted:", "jit:lease-revoked:"}

// maxOpenSecurityAlerts bounds the security alerts open at once on one device.
const maxOpenSecurityAlerts = 50

// securityAlert reports whether an endpoint alert is in the security pool (its prefix, or critical severity).
func securityAlert(key, severity string) bool {
	if !endpointAlert(key) {
		return false
	}
	if severity == "critical" {
		return true
	}
	for _, p := range securityAlertPrefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

func (m *module) raiseAlert(ctx context.Context, al Alert) {
	h := getHooks()
	if h.RaiseAlert == nil {
		return
	}
	if endpointAlert(al.Key) {
		security := securityAlert(al.Key, al.Severity)
		// The pool an open alert belongs to is decided as for the new one: by its prefix and its severity.
		var open int
		err := m.a.DB.QueryRow(ctx, `select count(*) from alerts where device_id = $1 and status <> 'resolved' and condition_key <> $2
			and split_part(condition_key, ':', 1) || ':' || split_part(condition_key, ':', 2) || ':' = any($3)
			and (severity = 'critical' or split_part(condition_key, ':', 1) || ':' || split_part(condition_key, ':', 2) || ':' = any($4)) = $5`,
			al.DeviceID, al.Key, endpointAlertPrefixes, securityAlertPrefixes, security).Scan(&open)
		switch {
		case err != nil:
			// The count is a flood guard; an alert is never dropped because it could not be counted.
		case security && open >= maxOpenSecurityAlerts:
			h.RaiseAlert(ctx, Alert{DeviceID: al.DeviceID, Key: "jit:too_many_security_alerts", Kind: "jit", Severity: "critical",
				Title:   "Admin access: too many security alerts from this device",
				Message: fmt.Sprintf("The device has %d open admin access security alerts; further ones are not raised until some are resolved. Check the device.", open),
				Notify:  true})
			return
		case !security && open >= maxOpenAlerts:
			// One alert says the device is over the cap (it stays open until resolved, so this does not repeat).
			h.RaiseAlert(ctx, Alert{DeviceID: al.DeviceID, Key: "jit:too_many_alerts", Kind: "jit", Severity: "major",
				Title:   "Admin access: too many alerts from this device",
				Message: fmt.Sprintf("The device has %d open admin access alerts; further ones it causes are not raised until some are resolved.", open),
				Notify:  true})
			return
		}
	}
	// One open alert per device and key. A report more severe than the open alert for its key replaces it, so the new
	// severity, text, and data show and someone is notified (review W1T3a-L2); a less severe report leaves it as it is.
	// The hook does that in one transaction, and nothing while the device is in maintenance mode, so an open alert is
	// never closed without its replacement (review W1T3d2-L2).
	h.RaiseAlert(ctx, al)
}

func (m *module) resolveAlert(ctx context.Context, deviceID int64, key, note string) {
	if h := getHooks(); h.ResolveAlert != nil {
		h.ResolveAlert(ctx, deviceID, key, note)
	}
}

func (m *module) notify(n Notice) {
	if h := getHooks(); h.Notify != nil {
		go h.Notify(n)
	}
}

func (m *module) safely(what string, fn func()) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("jit worker panicked", "what", what, "panic", rec)
		}
	}()
	fn()
}

// clip makes untrusted text safe to store and show: valid UTF-8, no control characters, at most n bytes.
func clip(s string, n int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

var hexRe = func(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func isSHA256(s string) bool { return hexRe(s, 64) }

// humanTech refuses what must come from a technician signed in to the portal (coordinator decision D-b): API keys
// cannot produce grants, and some actions also need a session signed in with a second factor.
func humanTech(u *auth.User, needSecondFactor bool) error {
	if u == nil || u.ViaAPIKey {
		return httpx.Forbidden("this needs a technician signed in to the portal; API keys cannot do it")
	}
	if needSecondFactor && u.SecondFactor == "" {
		return httpx.Forbidden("Two-factor sign-in is required: sign out and sign in again with your authenticator code or single sign-on")
	}
	return nil
}

func errConflict(msg, code string) *httpx.Error {
	return &httpx.Error{Status: 409, Message: msg, Code: code}
}
