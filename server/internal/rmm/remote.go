package rmm

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"kajigger/internal/httpx"
	"kajigger/internal/vault"
)

// Remote access ("ITKJ Remote"). IT-Kajigger brokers every session: it checks the technician, tells the
// agent to arm the module for one session, hands the viewer a one-time launch link, and records what
// happened. The contract is the last section of docs/api/rmm.md and section 9 of docs/agent-protocol.md.
//
//	remote.go           instance settings, the token key, what goes into an agent's policy, device rows
//	remote_token.go     pure helpers: tokens, the launch link, passwords, addresses
//	remote_sessions.go  the session flow (request, arm, launch, end, expiry)
//	remote_public.go    /remote/v1: what the module and the rendezvous server call without signing in

const (
	remoteSettingKey     = "remote"           // the settings row
	remoteTokenKeySecret = "remote.token_key" // sealed Ed25519 seed; never returned
	remoteDefaultTTL     = 120
	remoteStateTTL       = 10 * time.Second
)

// errRemoteStored says that something remote access keeps in the settings cannot be used. Like vault.ErrOpen, and
// unlike a failed query, it stays that way until someone changes it.
var errRemoteStored = errors.New("the stored value is not valid")

// remoteSettings is the "remote" setting.
type remoteSettings struct {
	Enabled           bool   `json:"enabled"`
	RendezvousAddress string `json:"rendezvous_address"` // host[:port]; empty = the public URL's host
	RelayAddress      string `json:"relay_address"`
	ServerKey         string `json:"server_key"` // the rendezvous server's public key (base64); empty = read the key file
	SessionTTLSeconds int    `json:"session_ttl_seconds"`
	// DeviceTokenCheck says the rendezvous server forwards each session token to the device (server fork: field
	// 1001 of PunchHole, FetchLocalAddr, and RequestRelay). Only then do devices get the token key, and a module that has the key refuses
	// every connection whose token it cannot verify. Turning it off takes the key away again: that is the way
	// back when the rendezvous server is rolled back to an image that does not forward tokens.
	DeviceTokenCheck bool `json:"device_token_check"`
	// ConfigChangedAt is when something devices write into the module last changed here (turned on or off, an address,
	// the server key, the device token check). Devices whose last report is older have not confirmed it yet.
	ConfigChangedAt *time.Time `json:"config_changed_at,omitempty"`

	// Guest access (remote_guest.go). GuestEnabled lets technicians make guest links; it is off until an administrator
	// turns it on, and only while DeviceTokenCheck is on. GuestURL is the https address guest links use when it is not
	// the server address. Nothing here is written into the module.
	GuestEnabled        bool   `json:"guest_enabled"`
	GuestURL            string `json:"guest_url"`
	GuestMaxLinkDays    int    `json:"guest_max_link_days"`
	GuestNotifyChannels *bool  `json:"guest_notify_channels,omitempty"`

	// Remote support with a code (remote_support.go). SupportEnabled lets technicians make support codes for computers
	// without the agent; it is off until an administrator turns it on, and only while DeviceTokenCheck is on. SupportURL
	// is the https address sealed into ITKJ Remote Support and announced to people when it is not the guest page
	// address or the server address. Nothing here is written into the module.
	SupportEnabled        bool   `json:"support_enabled"`
	SupportURL            string `json:"support_url"`
	SupportCodeMinutes    int    `json:"support_code_minutes"`
	SupportMaxCodeDays    int    `json:"support_max_code_days"`
	SupportWaitMinutes    int    `json:"support_wait_minutes"`
	SupportSessionMinutes int    `json:"support_session_minutes"`
	SupportClipboard      *bool  `json:"support_clipboard,omitempty"`
	SupportFileTransfer   *bool  `json:"support_file_transfer,omitempty"`
	SupportAudio          bool   `json:"support_audio"`
	SupportNotifyChannels bool   `json:"support_notify_channels"`
}

// guestNotifyChannels says whether the alert channels hear about guest sessions (default on).
func (s remoteSettings) guestNotifyChannels() bool { return s.GuestNotifyChannels == nil || *s.GuestNotifyChannels }

// remotePackage is a published build of the module ("remote") or the technician viewer ("viewer").
type remotePackage struct {
	Version   string    `json:"version"`
	SHA256    string    `json:"sha256"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
	OS        string    `json:"os"`
	Arch      string    `json:"arch"`
	Signed    bool      `json:"signed"` // the file carries an Authenticode signature
	// SealedURL is the support address sealed into an ITKJ Remote Support build (remote_support_seal.go).
	SealedURL string `json:"-"`
	// Withdrawn is true when another build of the same component and platform has a newer version: a newer build
	// was withdrawn (deleted while this one remained, so it is kept inactive), or this older one was uploaded after it.
	// Either way the published build is a deliberate step back, and agents are told they may downgrade to it.
	Withdrawn bool `json:"-"`
}

// remoteInstance is the instance-wide remote access state: the settings and everything derived from them.
type remoteInstance struct {
	Settings   remoteSettings
	Rendezvous string // effective host:port
	Relay      string
	Key        string
	KeySource  string // setting | file | none
	APIURL     string // what modules are told to report to
	// TokenKey is the session token public key (base64) devices verify tokens with; "" unless the
	// DeviceTokenCheck setting is on.
	TokenKey       string
	Ready          bool // enabled, key known, and a module package published
	NotReadyReason string
	packages       map[string]remotePackage // "component/os/arch" -> the latest active build
	latest         map[string]remotePackage // component -> the latest active build for any platform
}

func (ri *remoteInstance) packageFor(component, osFamily, arch string) (remotePackage, bool) {
	if arch == "" {
		arch = "x86_64"
	}
	p, ok := ri.packages[component+"/"+osFamily+"/"+arch]
	return p, ok
}

// cmpModuleVersion orders ITKJ Remote versions like semantic versioning does: the numbers, then a prerelease
// before its release, then the prerelease's dot-separated parts, numeric ones by value (1.5.3-itkj.10 is newer
// than 1.5.3-itkj.9). The agent orders them the same way (remote/manager.rs, module_version_older).
func cmpModuleVersion(a, b string) int {
	split := func(v string) (nums []int, pre []string, ok bool) {
		if i := strings.IndexByte(v, '+'); i >= 0 {
			v = v[:i]
		}
		core, p, _ := strings.Cut(v, "-")
		for _, s := range strings.Split(core, ".") {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				return nil, nil, false
			}
			nums = append(nums, n)
		}
		if p != "" {
			pre = strings.Split(p, ".")
		}
		return nums, pre, len(nums) > 0 && len(nums) <= 4
	}
	an, ap, aok := split(a)
	bn, bp, bok := split(b)
	switch {
	case !aok || !bok:
		return strings.Compare(a, b)
	}
	if c := slices.Compare(an, bn); c != 0 {
		return c
	}
	switch {
	case len(ap) == 0 && len(bp) == 0:
		return 0
	case len(ap) == 0:
		return 1
	case len(bp) == 0:
		return -1
	}
	for i := 0; i < len(ap) && i < len(bp); i++ {
		x, xerr := strconv.Atoi(ap[i])
		y, yerr := strconv.Atoi(bp[i])
		var c int
		switch {
		case xerr == nil && yerr == nil:
			c = cmp.Compare(x, y)
		case xerr == nil:
			c = -1
		case yerr == nil:
			c = 1
		default:
			c = strings.Compare(ap[i], bp[i])
		}
		if c != 0 {
			return c
		}
	}
	return cmp.Compare(len(ap), len(bp))
}

// remoteState caches the instance state briefly: it is consulted for every policy an agent is sent.
type remoteState struct {
	mu   sync.Mutex
	inst *remoteInstance
	at   time.Time
	// last is the most recent state that could be read. It stands in when the database cannot be read:
	// telling agents that remote access is off would make them remove the module.
	last     *remoteInstance
	tokenKey ed25519.PrivateKey
}

// invalidateRemote drops the cached state after a settings change or a package upload.
func (m *module) invalidateRemote() {
	m.remote.mu.Lock()
	m.remote.inst = nil
	m.remote.mu.Unlock()
}

// remoteSettingsChanged makes connected agents pick up new remote settings or a new package: the remote
// section is part of the policy they are sent, so its version changes with it.
func (m *module) remoteSettingsChanged() {
	m.invalidateRemote()
	m.policies.clear()
	m.refreshPolicies()
}

func (m *module) loadRemoteSettings(ctx context.Context) (remoteSettings, error) {
	s := remoteSettings{SessionTTLSeconds: remoteDefaultTTL}
	if found, err := m.a.GetSetting(ctx, remoteSettingKey, &s); err != nil {
		if found {
			err = fmt.Errorf("remote access settings: %w: %v", errRemoteStored, err)
		}
		return s, err
	}
	if s.SessionTTLSeconds < 30 || s.SessionTTLSeconds > 600 {
		s.SessionTTLSeconds = remoteDefaultTTL
	}
	if s.GuestMaxLinkDays < 1 || s.GuestMaxLinkDays > guestMaxLinkDaysLimit {
		s.GuestMaxLinkDays = guestDefaultMaxLinkDays
	}
	s.normalizeSupport()
	return s, nil
}

// remoteInstance returns the instance state, at most remoteStateTTL old.
func (m *module) remoteInstance(ctx context.Context) (*remoteInstance, error) {
	m.remote.mu.Lock()
	if inst := m.remote.inst; inst != nil && time.Since(m.remote.at) < remoteStateTTL {
		m.remote.mu.Unlock()
		return inst, nil
	}
	m.remote.mu.Unlock()

	ri, err := m.readRemoteInstance(ctx)
	m.remote.mu.Lock()
	defer m.remote.mu.Unlock()
	if err != nil {
		if m.remote.last != nil {
			slog.Warn("remote access state could not be read; using the last known state", "err", err)
			return m.remote.last, nil
		}
		return nil, err
	}
	m.remote.inst, m.remote.last, m.remote.at = ri, ri, time.Now()
	return ri, nil
}

// readRemoteInstance reads the instance state from the settings, the key file, and the published packages.
func (m *module) readRemoteInstance(ctx context.Context) (*remoteInstance, error) {
	s, err := m.loadRemoteSettings(ctx)
	if err != nil {
		return nil, err
	}
	ri := &remoteInstance{Settings: s, APIURL: m.a.PublicURL() + "/remote/v1", KeySource: "none",
		Rendezvous: effectiveRemoteAddress(s.RendezvousAddress, m.a.PublicURL(), remoteRendezvousPort),
		Relay:      effectiveRemoteAddress(s.RelayAddress, m.a.PublicURL(), remoteRelayPort),
		packages:   map[string]remotePackage{}, latest: map[string]remotePackage{}}
	keyProblem := ""
	switch {
	case s.ServerKey != "":
		ri.Key, ri.KeySource = s.ServerKey, "setting"
	case m.a.Cfg.RemoteKeyFile != "":
		// The file's content is never put in a message: it is only used when it is a well-formed key.
		raw, err := os.ReadFile(m.a.Cfg.RemoteKeyFile)
		key := strings.TrimSpace(string(raw))
		switch {
		case err != nil:
			keyProblem = "The key file named by KAJIGGER_REMOTE_KEY_FILE could not be read."
		case !validRemoteServerKey(key):
			keyProblem = "The key file named by KAJIGGER_REMOTE_KEY_FILE does not hold a rendezvous server public key."
		default:
			ri.Key, ri.KeySource = key, "file"
		}
	}
	rows, err := m.a.DB.Query(ctx, `select component, os, arch, version, sha256, size, created_at, coalesce(signature->>'signed' = 'true', false),
			coalesce(signature->'sealed'->>'support_url', ''),
			coalesce((select array_agg(o.version) from agent_releases o where o.component = r.component and o.os = r.os and o.arch = r.arch
				and o.id <> r.id), '{}')
		from agent_releases r where component in ('remote', 'viewer', 'support') and active order by created_at desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var component string
		var p remotePackage
		var inactive []string
		if err := rows.Scan(&component, &p.OS, &p.Arch, &p.Version, &p.SHA256, &p.Size, &p.CreatedAt, &p.Signed, &p.SealedURL, &inactive); err != nil {
			return nil, err
		}
		for _, v := range inactive {
			if cmpModuleVersion(v, p.Version) > 0 {
				p.Withdrawn = true
			}
		}
		// Newest first, so the first build seen for a platform is the one to use.
		if _, seen := ri.packages[component+"/"+p.OS+"/"+p.Arch]; !seen {
			ri.packages[component+"/"+p.OS+"/"+p.Arch] = p
		}
		if _, seen := ri.latest[component]; !seen {
			ri.latest[component] = p
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if s.DeviceTokenCheck {
		if ri.TokenKey, err = m.remoteTokenPublicKey(ctx); err != nil {
			return nil, err
		}
	}
	_, published := ri.latest["remote"]
	switch {
	case !s.Enabled:
		ri.NotReadyReason = "Remote access is turned off."
	case ri.Rendezvous == "" || ri.Relay == "":
		ri.NotReadyReason = "The rendezvous and relay addresses are not known."
	case ri.Key == "" && keyProblem != "":
		ri.NotReadyReason = keyProblem
	case ri.Key == "":
		ri.NotReadyReason = "The rendezvous server's public key is not known. Enter it, or set KAJIGGER_REMOTE_KEY_FILE on the server."
	case !published:
		ri.NotReadyReason = "No ITKJ Remote package has been published."
	default:
		ri.Ready = true
	}
	return ri, nil
}

// remoteTokenKey returns the instance's Ed25519 key for session tokens, creating it on first use. The seed
// is a sealed secret; only the public half ever leaves the server.
func (m *module) remoteTokenKey(ctx context.Context) (ed25519.PrivateKey, error) {
	m.remote.mu.Lock()
	key := m.remote.tokenKey
	m.remote.mu.Unlock()
	if key != nil {
		return key, nil
	}
	load := func() (ed25519.PrivateKey, error) {
		stored, err := m.a.GetSecret(ctx, remoteTokenKeySecret)
		if err != nil || stored == "" {
			return nil, err
		}
		seed, err := base64.StdEncoding.DecodeString(stored)
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("remote access token key: %w", errRemoteStored)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	key, err := load()
	if err != nil {
		return nil, err
	}
	if key == nil {
		// A database lock makes two servers that share a database agree on one key.
		conn, err := m.a.DB.Acquire(ctx)
		if err != nil {
			return nil, err
		}
		defer conn.Release()
		if _, err := conn.Exec(ctx, `select pg_advisory_lock(727275)`); err != nil {
			return nil, err
		}
		defer conn.Exec(context.Background(), `select pg_advisory_unlock(727275)`)
		if key, err = load(); err != nil {
			return nil, err
		}
		if key == nil {
			seed := make([]byte, ed25519.SeedSize)
			if _, err := rand.Read(seed); err != nil {
				return nil, err
			}
			if err := m.a.SetSecret(ctx, remoteTokenKeySecret, base64.StdEncoding.EncodeToString(seed)); err != nil {
				return nil, err
			}
			key = ed25519.NewKeyFromSeed(seed)
			slog.Info("created the remote access token key")
		}
	}
	m.remote.mu.Lock()
	m.remote.tokenKey = key
	m.remote.mu.Unlock()
	return key, nil
}

func (m *module) remoteTokenPublicKey(ctx context.Context) (string, error) {
	key, err := m.remoteTokenKey(ctx)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)), nil
}

// ---------------------------------------------------------------- settings API

func (m *module) remoteSettingsView(ctx context.Context) (map[string]any, error) {
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return nil, err
	}
	pub, err := m.remoteTokenPublicKey(ctx)
	if err != nil {
		return nil, err
	}
	pkg := func(component string) any {
		if p, ok := ri.latest[component]; ok {
			return p
		}
		return nil
	}
	var reason any
	if !ri.Ready {
		reason = ri.NotReadyReason
	}
	pending, pendingOffline, err := m.remoteDevicesPending(ctx, ri.Settings.ConfigChangedAt)
	if err != nil {
		return nil, err
	}
	s := ri.Settings
	guest := m.guestSettingsView(ctx, ri)
	return map[string]any{"guest": guest, "support": m.supportSettingsView(ctx, ri),
		"devices_pending": pending, "devices_pending_offline": pendingOffline, "config_changed_at": s.ConfigChangedAt,
		"enabled": s.Enabled, "rendezvous_address": s.RendezvousAddress, "relay_address": s.RelayAddress,
		"server_key": s.ServerKey, "session_ttl_seconds": s.SessionTTLSeconds, "device_token_check": s.DeviceTokenCheck,
		"effective_rendezvous": ri.Rendezvous, "effective_relay": ri.Relay, "effective_key": ri.Key, "key_source": ri.KeySource,
		"api_url": ri.APIURL, "token_public_key": pub, "ready": ri.Ready, "not_ready_reason": reason,
		"packages": map[string]any{"remote": pkg("remote"), "viewer": pkg("viewer"), "support": pkg("support")},
	}, nil
}

// remoteDevicesPending counts the approved devices with ITKJ Remote installed that have not confirmed the current
// remote access settings: their last report says the module is not configured, or it is older than the last change
// (since). After a change the agent reconfigures the module and reports at once, so an online device leaves the
// count within seconds; offline ones take the settings when they connect. This is what to wait for after turning the
// device token check off, before rolling the rendezvous server back.
func (m *module) remoteDevicesPending(ctx context.Context, since *time.Time) (pending, offline int, err error) {
	var changed *string
	if since != nil {
		t := since.UTC().Format(time.RFC3339Nano)
		changed = &t
	}
	rows, err := m.a.DB.Query(ctx, `select d.id from devices d where d.approval = 'approved' and d.remote ->> 'installed' = 'true'
		and (d.remote ->> 'configured' is distinct from 'true' or ($1::text is not null and (d.remote_reported_at is null
			or d.remote_reported_at < $1::text::timestamptz)))`, changed)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return 0, 0, err
		}
		pending++
		if !m.hub.online(id) {
			offline++
		}
	}
	return pending, offline, rows.Err()
}

// GET /rmm/remote/settings
func (m *module) getRemoteSettings(w http.ResponseWriter, r *http.Request) error {
	m.invalidateRemote() // the settings page shows the current state, not a cached one
	v, err := m.remoteSettingsView(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

// PUT /rmm/remote/settings (admin): only the fields that are sent change.
func (m *module) putRemoteSettings(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Enabled           *bool   `json:"enabled"`
		RendezvousAddress *string `json:"rendezvous_address"`
		RelayAddress      *string `json:"relay_address"`
		ServerKey         *string `json:"server_key"`
		SessionTTLSeconds *int    `json:"session_ttl_seconds"`
		DeviceTokenCheck  *bool   `json:"device_token_check"`

		GuestEnabled        *bool   `json:"guest_enabled"`
		GuestURL            *string `json:"guest_url"`
		GuestMaxLinkDays    *int    `json:"guest_max_link_days"`
		GuestNotifyChannels *bool   `json:"guest_notify_channels"`

		supportSettingsInput
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.loadRemoteSettings(ctx)
	if err != nil {
		return err
	}
	var changed []string
	address := func(name, label string, dst *string, v *string) error {
		if v == nil {
			return nil
		}
		val := strings.TrimSpace(*v)
		if val != "" {
			if _, _, err := splitRemoteAddress(val); errors.Is(err, errRemotePort) {
				return httpx.BadRequest("The port in the " + label + " address must be a number between 1 and 65535.")
			} else if err != nil {
				return httpx.BadRequest("The " + label + " address must be a host name or an IP address, optionally followed by a port (for example remote.example.com or remote.example.com:21116).")
			}
		}
		if val != *dst {
			*dst = val
			changed = append(changed, name)
		}
		return nil
	}
	if err := address("rendezvous_address", "rendezvous", &s.RendezvousAddress, in.RendezvousAddress); err != nil {
		return err
	}
	if err := address("relay_address", "relay", &s.RelayAddress, in.RelayAddress); err != nil {
		return err
	}
	if in.ServerKey != nil {
		key := strings.TrimSpace(*in.ServerKey)
		if key != "" && !validRemoteServerKey(key) {
			return httpx.BadRequest("The server key must be the rendezvous server's public key in base64 (the content of its .pub key file).")
		}
		if key != s.ServerKey {
			s.ServerKey = key
			changed = append(changed, "server_key")
		}
	}
	if in.SessionTTLSeconds != nil {
		if *in.SessionTTLSeconds < 30 || *in.SessionTTLSeconds > 600 {
			return httpx.BadRequest("The time a device stays armed (session_ttl_seconds) must be between 30 and 600 seconds.")
		}
		if *in.SessionTTLSeconds != s.SessionTTLSeconds {
			s.SessionTTLSeconds = *in.SessionTTLSeconds
			changed = append(changed, "session_ttl_seconds")
		}
	}
	if in.DeviceTokenCheck != nil && *in.DeviceTokenCheck != s.DeviceTokenCheck {
		s.DeviceTokenCheck = *in.DeviceTokenCheck
		changed = append(changed, map[bool]string{true: "devices check session tokens", false: "devices no longer check session tokens"}[s.DeviceTokenCheck])
	}
	if in.Enabled != nil && *in.Enabled != s.Enabled {
		s.Enabled = *in.Enabled
		changed = append(changed, map[bool]string{true: "turned on", false: "turned off"}[s.Enabled])
	}
	guestWasOn := s.GuestEnabled
	guestChanged, err := applyGuestSettings(&s, in.GuestEnabled, in.GuestURL, in.GuestMaxLinkDays, in.GuestNotifyChannels)
	if err != nil {
		return err
	}
	if s.GuestEnabled && !s.DeviceTokenCheck {
		// The device itself must verify every guest's session token (docs/plans/guest-remote-access.md, 6.2).
		if guestWasOn {
			return httpx.BadRequest("Guest access needs \"Devices check session tokens\". Turn guest access off first.")
		}
		return httpx.BadRequest("Guest access needs \"Devices check session tokens\" to be on, so each device checks a guest's session token itself.")
	}
	changed = append(changed, guestChanged...)
	supportWasOn := s.SupportEnabled
	supportChanged, err := applySupportSettings(&s, in.supportSettingsInput)
	if err != nil {
		return err
	}
	if s.SupportEnabled && !s.DeviceTokenCheck {
		// ITKJ Remote Support checks every session token itself; the setting is what says the rendezvous server
		// forwards tokens (docs/plans/remote-support-code.md, section 8).
		if supportWasOn {
			return httpx.BadRequest("Remote support needs \"Devices check session tokens\". Turn remote support off first.")
		}
		return httpx.BadRequest("Remote support needs \"Devices check session tokens\" to be on, so the rendezvous server passes each session token on to ITKJ Remote Support.")
	}
	changed = append(changed, supportChanged...)
	if len(changed) > 0 {
		// Everything but the session time limit and the guest and support settings is written into the module (the
		// agent's configuration hash).
		for _, c := range changed {
			if c != "session_ttl_seconds" && !strings.HasPrefix(c, "guest ") && !strings.HasPrefix(c, "support ") {
				now := time.Now()
				s.ConfigChangedAt = &now
				break
			}
		}
		if err := m.a.SetSetting(ctx, remoteSettingKey, s); err != nil {
			return err
		}
		m.a.Audit(r, "update", "settings", remoteSettingKey, 0, "Remote access settings changed: "+strings.Join(changed, ", "))
		m.remoteSettingsChanged()
		if guestWasOn && !s.GuestEnabled {
			// Links stop working at once, and so do the sessions they started.
			m.endGuestSessions(context.WithoutCancel(ctx), guestEndFilter{}, "Guest access was turned off for this server.")
		}
		if supportWasOn && !s.SupportEnabled {
			// Codes stop working at once, and every request ends.
			m.endAllSupport(context.WithoutCancel(ctx), "Remote support was turned off for this server.")
		}
		// A new support (or guest page) address is sealed into ITKJ Remote Support: its builds are signed again.
		m.resealSupport()
	} else {
		m.invalidateRemote()
	}
	v, err := m.remoteSettingsView(ctx)
	if err != nil {
		return err
	}
	httpx.OK(w, v)
	return nil
}

// viewerInfo describes the published viewer for the "Install the viewer" prompt. The download link is
// relative so it works from whatever address the technician's browser reached the UI on.
func (ri *remoteInstance) viewerInfo(osFamily, arch string) map[string]any {
	if osFamily == "" {
		osFamily = "windows"
	}
	if arch == "" {
		arch = "x86_64"
	}
	out := map[string]any{"published": false, "version": nil, "size": nil, "download_url": nil, "scheme": remoteScheme}
	if p, ok := ri.packageFor("viewer", osFamily, arch); ok {
		out["published"], out["version"], out["size"] = true, p.Version, p.Size
		out["download_url"] = remoteDownloadURL("viewer", osFamily, arch)
	}
	return out
}

func remoteDownloadURL(component, osFamily, arch string) string {
	return fmt.Sprintf("/agent/v1/download/%s?os=%s&arch=%s", component, osFamily, arch)
}

// GET /rmm/remote/viewer[?os=windows&arch=x86_64]
func (m *module) getRemoteViewer(w http.ResponseWriter, r *http.Request) error {
	ri, err := m.remoteInstance(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, ri.viewerInfo(r.URL.Query().Get("os"), r.URL.Query().Get("arch")))
	return nil
}

// ---------------------------------------------------------------- policy

// remotePolicy is the remote section of a policy with the defaults filled in.
type remotePolicy struct {
	Enabled      bool
	Access       string // unattended | prompt | prompt_if_signed_in
	Clipboard    bool
	FileTransfer bool
	Audio        bool
	// GuestLinks lets technicians invite guests to devices under the policy (remote_guest.go). Default on: the
	// instance setting is the opt-in.
	GuestLinks bool
}

var remoteAccessModes = map[string]bool{"unattended": true, "prompt": true, "prompt_if_signed_in": true}

// remote returns the policy's remote section. A missing section means remote access is off; a missing
// key inside it gets the default (ask when someone is signed in, everything allowed).
func (pc *PolicyConfig) remote() remotePolicy {
	orTrue := func(b *bool) bool { return b == nil || *b }
	rp := remotePolicy{Enabled: pc.Remote.Enabled, Access: pc.Remote.Access, Clipboard: orTrue(pc.Remote.Clipboard),
		FileTransfer: orTrue(pc.Remote.FileTransfer), Audio: orTrue(pc.Remote.Audio), GuestLinks: orTrue(pc.Remote.Guest.Links)}
	if !remoteAccessModes[rp.Access] {
		rp.Access = "prompt_if_signed_in"
	}
	return rp
}

// applyRemote finishes the policy an agent is sent with the parts that do not come from policy authors: the
// remote section gets the instance's servers and the package for the device's platform, enabled is forced
// off unless the instance is ready, and (while remote access is on for the device) the rendezvous and relay
// hosts join the lockdown allow list so an isolated device stays reachable. It then recomputes the policy
// version, which is how agents learn of a settings change or a new package.
//
// A failed query is returned (resolvePolicy). A stored key or setting that cannot be used turns remote access off
// instead: it would fail every time, and hold back the rest of every device's policy.
func (m *module) applyRemote(ctx context.Context, ep *effectivePolicy, deviceID int64, osFamily, arch string) error {
	rp := ep.Cfg.remote()
	sec := map[string]any{"enabled": false, "access": rp.Access, "clipboard": rp.Clipboard,
		"file_transfer": rp.FileTransfer, "audio": rp.Audio}
	unusable := func(err error) bool { return errors.Is(err, errRemoteStored) || errors.Is(err, vault.ErrOpen) }
	ri, err := m.remoteInstance(ctx)
	switch {
	case err == nil:
		applyRemoteSection(ep.AgentCfg, sec, rp, ri, osFamily, arch)
		if server, ok := sec["server"].(map[string]any); ok {
			// The module reports to the device's own address (remote_reports_auth.go).
			url, err := m.remoteReportURL(ctx, deviceID)
			if err != nil {
				if !unusable(err) {
					return err
				}
				slog.Warn("remote access report key unavailable", "err", err)
			}
			server["api"] = url
		}
	case unusable(err):
		slog.Warn("remote access state unavailable; sending remote as disabled", "err", err)
	default:
		return err
	}
	ep.AgentCfg["remote"] = sec
	ep.AgentVer = agentConfigVersion(ep.AgentCfg)
	return nil
}

// applyRemoteSection is the part of applyRemote that needs no database.
func applyRemoteSection(agentCfg, sec map[string]any, rp remotePolicy, ri *remoteInstance, osFamily, arch string) {
	if arch == "" {
		arch = "x86_64"
	}
	// token_key is always present, "" when devices do not check tokens: the agent then clears the module's key, so
	// turning the setting off reaches every device as surely as turning it on.
	sec["server"] = map[string]any{"rendezvous": ri.Rendezvous, "relay": ri.Relay, "key": ri.Key, "api": ri.APIURL,
		"token_key": ri.TokenKey}
	pkg, ok := ri.packageFor("remote", osFamily, arch)
	if !ok {
		return // nothing the device could install
	}
	pkgSec := map[string]any{"version": pkg.Version, "sha256": pkg.SHA256, "url": remoteDownloadURL("remote", osFamily, arch)}
	if pkg.Signed {
		// The agent then also checks the file's signature against its publisher list (protocol section 10).
		pkgSec["signed"] = true
	}
	if pkg.Withdrawn {
		// A newer module was withdrawn; devices that have it go back to this one.
		pkgSec["allow_downgrade"] = true
	}
	sec["package"] = pkgSec
	if !ri.Ready || !rp.Enabled {
		return
	}
	sec["enabled"] = true
	// Lockdown allow list entries are bare hosts or addresses (docs/agent-protocol.md section 4.1). The
	// policy's own map is shared with what technicians are shown, so it is copied before it is changed.
	lockdown, _ := agentCfg["lockdown"].(map[string]any)
	lockdown = cloneMap(lockdown)
	existing, _ := lockdown["allow"].([]any)
	allow := append(make([]any, 0, len(existing)+2), existing...)
	for _, host := range []string{remoteHost(ri.Rendezvous), remoteHost(ri.Relay)} {
		found := host == ""
		for _, v := range allow {
			if s, _ := v.(string); strings.EqualFold(strings.TrimSpace(s), host) {
				found = true
			}
		}
		if !found {
			allow = append(allow, host)
		}
	}
	lockdown["allow"] = allow
	agentCfg["lockdown"] = lockdown
}

// ---------------------------------------------------------------- device rows

// remoteDeviceCols are the extra columns device queries select so decorateRemote can build the documented
// "remote" and "remote_ready" fields. remote_folder_id and remote_class pick the policies that apply to the device
// (the same choice resolvePolicy makes); devices cannot override the remote section, so the policies alone decide it.
const remoteDeviceCols = `d.remote, d.remote_reported_at, ` + deviceFolderSQL + ` as remote_folder_id, ` + deviceClassSQL + ` as remote_class`

const deviceClassSQL = `(case when d.os_family = 'linux' then 'linux' when d.os_family = 'macos' then 'macos'
	when d.role = 'server' then 'windows_server' else 'windows_workstation' end)`

// remoteReport is what the agent last said about the module (the "remote" inventory section).
type remoteReport struct {
	Installed  bool    `json:"installed"`
	Version    string  `json:"version"`
	ID         string  `json:"id"`
	Service    string  `json:"service"` // running | stopped | missing
	Configured bool    `json:"configured"`
	Error      *string `json:"error"`
}

func (rr *remoteReport) running() bool { return rr != nil && rr.Installed && rr.Service == "running" }

// decorateRemote replaces the raw columns from remoteDeviceCols with the documented fields:
// remote (null until the agent has reported) and remote_ready.
func (m *module) decorateRemote(ctx context.Context, rows ...map[string]any) {
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		slog.Warn("remote access state unavailable", "err", err)
	}
	stacks := m.newStackCache()
	for _, row := range rows {
		var rp remotePolicy
		folderID, _ := row["remote_folder_id"].(int64)
		class, _ := row["remote_class"].(string)
		if ep, err := stacks.get(ctx, folderID, class); err == nil {
			rp = ep.Cfg.remote()
		}
		if rp.Access == "" {
			rp = (&PolicyConfig{}).remote()
		}
		reported, _ := row["remote"].(map[string]any)
		reportedAt := row["remote_reported_at"]
		delete(row, "remote_folder_id")
		delete(row, "remote_class")
		delete(row, "remote_reported_at")
		row["remote"], row["remote_ready"] = nil, false
		if reported == nil {
			continue
		}
		installed, _ := reported["installed"].(bool)
		service, _ := reported["service"].(string)
		row["remote"] = map[string]any{"policy_enabled": rp.Enabled, "access": rp.Access, "installed": installed,
			"version": reported["version"], "id": reported["id"], "service": service, "configured": reported["configured"],
			"error": reported["error"], "reported_at": reportedAt}
		id, _ := row["id"].(int64)
		row["remote_ready"] = ri != nil && ri.Ready && rp.Enabled && installed && service == "running" && m.hub.online(id)
	}
}
