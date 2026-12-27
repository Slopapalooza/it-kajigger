package rmm

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pquerna/otp/totp"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Ghost Shell (docs/ghost-shell.md, agent protocol section 11): a technician works on a device in the background
// through typed operations and a terminal the agent owns. The server is the authorization and audit authority: it
// opens workspaces (with an authenticator code when the policy asks), checks every call against the workspace's grant, records every
// change before sending it, and relays the terminal. Nothing it sends creates a desktop or touches the user's
// session.

const (
	ghostSettingKey = "ghost"
	ghostOpenWait   = 20 * time.Second
	ghostReadWait   = 30 * time.Second
	ghostChangeWait = 75 * time.Second // a service restart may take a minute
	ghostTermPoll   = 20 * time.Second
	ghostTermKeep   = 4 << 20 // base64 bytes of terminal output kept per terminal
	ghostLeaseMs    = 5000
	ghostMaxHours   = 12
	// ghostNightlyScanTime is when devices measure their disks unless the policy says otherwise.
	ghostNightlyScanTime = "03:00"
	ghostCodeReuse       = 90 * time.Second
	ghostMaxParams       = 64 << 10
	ghostMaxInput        = 64 << 10
	ghostTermsPerDesk    = 2
)

// ghostOps mirrors the agent's operation table: the panel each belongs to and whether it changes anything.
var ghostOps = map[string]struct {
	panel  string
	change bool
}{
	"events.channels":          {"events", false},
	"events.query":             {"events", false},
	"events.detail":            {"events", false},
	"services.list":            {"services", false},
	"services.control":         {"services", true},
	"printers.list":            {"printers", false},
	"printers.jobs":            {"printers", false},
	"printers.job_control":     {"printers", true},
	"printers.restart_spooler": {"printers", true},
	"processes.list":           {"processes", false},
	"processes.kill":           {"processes", true},
	"registry.list":            {"registry", false},
	"registry.value":           {"registry", false},
	"registry.search":          {"registry", false},
	"registry.search_cancel":   {"registry", false},
	"registry.create_key":      {"registry", true},
	"registry.set_value":       {"registry", true},
	"registry.rename_value":    {"registry", true},
	"registry.delete_value":    {"registry", true},
	"registry.delete_key":      {"registry", true},
	"registry.restore_key":     {"registry", true},
	"files.drives":             {"files", false},
	"files.list":               {"files", false},
	"files.properties":         {"files", false},
	"files.hash":               {"files", false},
	"files.download":           {"files", false},
	"files.create_folder":      {"files", true},
	"files.rename":             {"files", true},
	"files.delete":             {"files", true},
	"files.upload":             {"files", true},
	"files.summary":            {"files", false},
	"files.jobs":               {"files", false},
	"files.cancel":             {"files", false},
	"files.copy":               {"files", true},
	"files.move":               {"files", true},
	"files.scan":               {"files", false},
	"files.scan_status":        {"files", false},
	"files.scan_list":          {"files", false},
	"files.scan_largest":       {"files", false},
	"files.scan_places":        {"files", false},
	"files.scan_cancel":        {"files", false},
	"files.scan_open":          {"files", false},
	"files.empty":              {"files", true},
	"files.remove_profile":     {"files", true},
}

// ghostPanels are the Ghost Shell panels. A panel added here comes on in existing policies by itself
// (addNewGhostPanels); list it in ghostDefaultWrite too when it can change things by default.
var ghostPanels = []string{"events", "services", "printers", "processes", "registry", "files"}

// ghostDefaultWrite are the panels that can change things where a policy does not say.
var ghostDefaultWrite = []string{"services", "printers", "processes", "registry", "files"}

// GhostPolicy is the policy section "ghost". Read it through resolved(), which fills in the defaults.
type GhostPolicy struct {
	Enabled     *bool    `json:"enabled"` // on unless the policy turns it off
	Read        []string `json:"read"`
	Write       []string `json:"write"`
	Terminal    string   `json:"terminal"`     // system | off
	RequireCode bool     `json:"require_code"` // ask for an authenticator code every time a workspace opens
	Notice      string   `json:"notice"`       // none | tray
	Hours       int      `json:"hours"`
	// NightlyScan has the agent measure the device's disks every night, so that Disk space has numbers at once. On
	// unless the policy turns it off.
	NightlyScan     *bool  `json:"nightly_scan"`
	NightlyScanTime string `json:"nightly_scan_time"` // HH:MM on the device's clock
	// A ticket is optional audit metadata (spec 14), never a condition for opening a workspace. Policies saved before
	// 2026-11-30 may still hold "require_ticket"; it is ignored.
}

func (g GhostPolicy) resolved() GhostPolicy {
	known := func(list []string) []string {
		out := []string{}
		for _, p := range list {
			if slices.Contains(ghostPanels, p) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
		return out
	}
	if g.Enabled == nil {
		on := true
		g.Enabled = &on
	}
	if g.Read == nil {
		g.Read = slices.Clone(ghostPanels)
	}
	g.Read = known(g.Read)
	if g.Write == nil {
		g.Write = slices.Clone(ghostDefaultWrite)
	}
	write := []string{}
	for _, p := range known(g.Write) {
		if slices.Contains(g.Read, p) {
			write = append(write, p)
		}
	}
	g.Write = write
	if g.Terminal != "off" {
		g.Terminal = "system"
	}
	if g.Notice != "tray" {
		g.Notice = "none"
	}
	if g.Hours <= 0 {
		g.Hours = 4
	}
	g.Hours = min(g.Hours, ghostMaxHours)
	if g.NightlyScan == nil {
		on := true
		g.NightlyScan = &on
	}
	if g.NightlyScanTime == "" {
		g.NightlyScanTime = ghostNightlyScanTime
	}
	return g
}

// validate refuses values the editor would not produce.
func (g GhostPolicy) validate() error {
	if g.NightlyScanTime != "" && !hhmm.MatchString(g.NightlyScanTime) {
		return httpx.BadRequest("Ghost Shell: the time of the nightly disk space scan must be HH:MM, such as 03:00")
	}
	return nil
}

// scanSection is the agent's disk_scan section, or nil when the policy wants no nightly scan, or nobody could look at
// one because the Files panel is closed.
func (g GhostPolicy) scanSection() map[string]any {
	r := g.resolved()
	if !*r.Enabled || !*r.NightlyScan || !slices.Contains(r.Read, "files") {
		return nil
	}
	return map[string]any{"enabled": true, "time": r.NightlyScanTime}
}

// ghostSwitches are the instance-wide kill switches (spec 16). Turning one off takes effect on open workspaces.
type ghostSwitches struct {
	HostTools bool `json:"host_tools"`
	Terminal  bool `json:"terminal"`
}

func (m *module) ghostSwitches(ctx context.Context) ghostSwitches {
	s := ghostSwitches{HostTools: true, Terminal: true}
	if _, err := m.a.GetSetting(ctx, ghostSettingKey, &s); err != nil {
		slog.Warn("read ghost settings", "err", err)
	}
	return s
}

// ---------------------------------------------------------------- in-memory state

type ghostResultFrame struct {
	RequestID   string          `json:"request_id"`
	WorkspaceID int64           `json:"workspace_id"`
	OpID        string          `json:"op_id"`
	Status      string          `json:"status"`
	Error       string          `json:"error"`
	Result      json.RawMessage `json:"result"`
}

type ghostStateFrame struct {
	WorkspaceID int64  `json:"workspace_id"`
	Generation  int    `json:"generation"`
	State       string `json:"state"`
	Error       string `json:"error"`
}

type ghostCallWaiter struct {
	deviceID int64
	ch       chan ghostResultFrame
}

type ghostTermChunk struct {
	Cursor int64  `json:"cursor"`
	Data   string `json:"data"` // base64
}

// ghostTerm buffers one terminal's output for the browser's long poll.
type ghostTerm struct {
	mu          sync.Mutex
	id          string
	workspaceID int64
	deviceID    int64
	userID      int64
	chunks      []ghostTermChunk
	kept        int
	next        int64
	agentSeq    uint64
	state       string // starting | open | exited | failed | closed
	context     string // system | user: always SYSTEM; "user" adds the signed-in user's registry and names their folders
	contextUser string // with "user", whose context the agent found (DOMAIN\name)
	exitCode    *int64
	errMsg      string
	wake        chan struct{}
	created     time.Time
	ended       time.Time // when it stopped; it is forgotten some minutes later
}

// endLocked records that the terminal stopped and wakes the browser's poll.
func (t *ghostTerm) endLocked(state, why string) {
	t.state, t.errMsg = state, why
	if t.ended.IsZero() {
		t.ended = time.Now()
	}
	close(t.wake)
	t.wake = make(chan struct{})
}

func (t *ghostTerm) appendLocked(data string) {
	t.chunks = append(t.chunks, ghostTermChunk{Cursor: t.next, Data: data})
	t.next++
	t.kept += len(data)
	for t.kept > ghostTermKeep && len(t.chunks) > 1 {
		t.kept -= len(t.chunks[0].Data)
		t.chunks = t.chunks[1:]
	}
	close(t.wake)
	t.wake = make(chan struct{})
}

type ghostState struct {
	mu    sync.Mutex
	calls map[string]ghostCallWaiter
	opens map[int64]chan ghostStateFrame
	terms map[string]*ghostTerm
	codes map[string]time.Time
	// codeFails holds each technician's recent wrong authenticator codes (see codeBlocked).
	codeFails map[int64][]time.Time
}

// Wrong Ghost Shell codes a technician may enter within ghostCodeWindow before further codes are refused. Without
// a limit, a stolen browser session could guess the six digits (three are valid at any moment) given enough tries.
const (
	ghostCodeMaxFails = 5
	ghostCodeWindow   = 10 * time.Minute
)

// codeBlocked reports whether the technician has used up their wrong codes for now.
func (g *ghostState) codeBlocked(userID int64, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	kept := g.codeFails[userID][:0]
	for _, t := range g.codeFails[userID] {
		if now.Sub(t) < ghostCodeWindow {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(g.codeFails, userID)
	} else {
		g.codeFails[userID] = kept
	}
	return len(kept) >= ghostCodeMaxFails
}

func (g *ghostState) codeFailed(userID int64, now time.Time) {
	g.mu.Lock()
	g.codeFails[userID] = append(g.codeFails[userID], now)
	g.mu.Unlock()
}

func newGhostState() *ghostState {
	return &ghostState{calls: map[string]ghostCallWaiter{}, opens: map[int64]chan ghostStateFrame{},
		terms: map[string]*ghostTerm{}, codes: map[string]time.Time{}, codeFails: map[int64][]time.Time{}}
}

func randomID(prefix string) (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b[:]), nil
}

// useCode accepts a TOTP code once per user within the window it could be replayed in.
func (g *ghostState) useCode(userID int64, code string, now time.Time) bool {
	key := strconv.FormatInt(userID, 10) + ":" + code
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, t := range g.codes {
		if now.Sub(t) > ghostCodeReuse {
			delete(g.codes, k)
		}
	}
	if _, used := g.codes[key]; used {
		return false
	}
	g.codes[key] = now
	return true
}

func (g *ghostState) waitCall(requestID string, deviceID int64) chan ghostResultFrame {
	ch := make(chan ghostResultFrame, 1)
	g.mu.Lock()
	g.calls[requestID] = ghostCallWaiter{deviceID: deviceID, ch: ch}
	g.mu.Unlock()
	return ch
}

func (g *ghostState) forgetCall(requestID string) {
	g.mu.Lock()
	delete(g.calls, requestID)
	g.mu.Unlock()
}

func (g *ghostState) termsOf(workspaceID int64) []*ghostTerm {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []*ghostTerm
	for _, t := range g.terms {
		if t.workspaceID == workspaceID {
			out = append(out, t)
		}
	}
	return out
}

// endTerms marks a workspace's terminals closed for the browser (the agent ends them itself).
func (g *ghostState) endTerms(workspaceID int64, why string) {
	for _, t := range g.termsOf(workspaceID) {
		t.mu.Lock()
		if t.state == "open" || t.state == "starting" {
			t.endLocked("closed", why)
		}
		t.mu.Unlock()
	}
}

// ---------------------------------------------------------------- workspace rows

type ghostWorkspace struct {
	ID, DeviceID, ClientID, UserID int64
	Generation                     int
	Read, Write                    []string
	Terminal                       *string
	Notice                         bool
	State                          string
	ExpiresAt                      time.Time
	Closed                         bool
	TicketNumber                   *int64
	Technician                     string
}

func (m *module) loadWorkspace(ctx context.Context, id int64) (*ghostWorkspace, error) {
	w := &ghostWorkspace{ID: id}
	err := m.a.DB.QueryRow(ctx, `select g.device_id, g.client_id, g.user_id, g.generation, g.read_panels, g.write_panels, g.terminal,
		g.notice, g.state, g.expires_at, g.closed_at is not null, t.number, u.name
		from ghost_workspaces g join users u on u.id = g.user_id left join tickets t on t.id = g.ticket_id where g.id = $1`, id).
		Scan(&w.DeviceID, &w.ClientID, &w.UserID, &w.Generation, &w.Read, &w.Write, &w.Terminal, &w.Notice, &w.State, &w.ExpiresAt,
			&w.Closed, &w.TicketNumber, &w.Technician)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("workspace")
	}
	return w, err
}

func (w *ghostWorkspace) live() bool { return !w.Closed && time.Now().Before(w.ExpiresAt) }

func (w *ghostWorkspace) ticketLabel() string {
	if w.TicketNumber == nil {
		return ""
	}
	return "#" + strconv.FormatInt(*w.TicketNumber, 10)
}

// ownWorkspace loads a workspace the signed-in technician holds and that is still open.
func (m *module) ownWorkspace(r *http.Request) (*ghostWorkspace, *auth.User, error) {
	id, err := httpx.ID(r, "wid")
	if err != nil {
		return nil, nil, err
	}
	u := auth.From(r.Context())
	if u == nil {
		return nil, nil, httpx.Unauthorized()
	}
	if u.ViaAPIKey {
		return nil, nil, httpx.Forbidden("Ghost Shell works only from a signed-in browser session")
	}
	w, err := m.loadWorkspace(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	if w.UserID != u.ID {
		return nil, nil, httpx.Forbidden("only the technician who opened this workspace can work in it")
	}
	if !w.live() {
		return nil, nil, &httpx.Error{Status: http.StatusConflict, Code: "ControlExpired", Message: "this workspace is closed"}
	}
	return w, u, nil
}

const ghostWorkspaceCols = `g.id, g.device_id, coalesce(d.display_name, d.hostname) as device_name, g.client_id, c.name as client_name,
	concat_ws(' ', d.os_name, d.os_version) as os, d.last_user, d.role, g.user_id, u.name as technician, g.ticket_id,
	t.number as ticket_number, t.subject as ticket_subject, g.purpose, g.read_panels as read, g.write_panels as write,
	g.terminal, g.notice, g.state, g.error, g.generation, g.expires_at, greatest(0, extract(epoch from g.expires_at - now()))::int as seconds_left,
	g.created_at, g.ready_at, g.closed_at, g.close_reason, cu.name as closed_by_name`

const ghostWorkspaceFrom = ` from ghost_workspaces g join devices d on d.id = g.device_id join clients c on c.id = g.client_id
	join users u on u.id = g.user_id left join tickets t on t.id = g.ticket_id left join users cu on cu.id = g.closed_by`

func (m *module) workspaceView(ctx context.Context, id int64, viewer *auth.User) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, "select "+ghostWorkspaceCols+ghostWorkspaceFrom+" where g.id = $1", id)
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, httpx.NotFound("workspace")
	}
	m.decorateWorkspace(row, viewer)
	return row, nil
}

func (m *module) decorateWorkspace(row map[string]any, viewer *auth.User) {
	deviceID, _ := row["device_id"].(int64)
	c := m.hub.get(deviceID)
	row["online"] = c != nil
	// Whether the device's agent can start a terminal with the signed-in user's context (0.1.17 and later).
	row["user_context"] = c != nil && c.caps[ghostUserContextCap]
	// Whether the device's agent has the Files panel (0.1.32 and later).
	row["files_supported"] = c != nil && c.caps[ghostFilesCap]
	row["files_tree_supported"] = c != nil && c.caps[ghostFilesTreeCap]
	// Whether it can measure disk space, empty temporary folders, and remove user profiles (after 0.1.47).
	row["files_scan_supported"] = c != nil && c.caps[ghostFilesScanCap]
	// Whether it can make a new folder (after 0.1.49). A new file is an upload, which every agent with the panel takes.
	row["files_create_supported"] = c != nil && c.caps[ghostFilesCreateCap]
	if uid, ok := row["user_id"].(int64); ok && viewer != nil {
		row["is_mine"] = uid == viewer.ID
	}
}

// ---------------------------------------------------------------- eligibility and opening

type ghostDevice struct {
	ID, ClientID int64
	Name, OS     string
	Approval     string
	OSFamily     string
	Role         string
	LastUser     *string
}

func (m *module) ghostDevice(ctx context.Context, id int64) (*ghostDevice, error) {
	d := &ghostDevice{ID: id}
	err := m.a.DB.QueryRow(ctx, `select client_id, coalesce(display_name, hostname), concat_ws(' ', os_name, os_version), approval,
		os_family, role, last_user from devices where id = $1`, id).Scan(&d.ClientID, &d.Name, &d.OS, &d.Approval, &d.OSFamily, &d.Role, &d.LastUser)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("device")
	}
	return d, err
}

// ghostUnavailable says why Ghost Shell cannot open on a device right now ("" when it can).
func (m *module) ghostUnavailable(ctx context.Context, d *ghostDevice, pol GhostPolicy) (code, reason string) {
	switch {
	case d.OSFamily != "windows":
		return "UnsupportedEdition", "Ghost Shell is for Windows devices"
	case d.Approval != "approved":
		return "PolicyDenied", "the device is waiting for approval"
	case !*pol.Enabled:
		return "PolicyDenied", "Ghost Shell is turned off in this device's policy"
	case !m.ghostSwitches(ctx).HostTools:
		return "PolicyDenied", "an administrator has turned Ghost Shell off for every client"
	}
	c := m.hub.get(d.ID)
	if c == nil {
		return "SessionUnavailable", "the device is offline; Ghost Shell needs a live connection"
	}
	if !c.caps["ghost"] {
		return "EntitlementUnverified", "the agent on this device does not support Ghost Shell yet; update the agent"
	}
	if c.safeMode {
		return "PolicyDenied", "the agent runs in safe mode, so nothing could be changed"
	}
	return "", ""
}

func (m *module) devicePolicyGhost(ctx context.Context, deviceID int64) (GhostPolicy, *effectivePolicy, error) {
	ep, err := m.resolvePolicy(ctx, deviceID)
	if err != nil {
		return GhostPolicy{}, nil, err
	}
	return ep.Cfg.Ghost.resolved(), ep, nil
}

func (m *module) userTOTP(ctx context.Context, userID int64) (bool, []byte, error) {
	var on bool
	var enc []byte
	err := m.a.DB.QueryRow(ctx, `select totp_enabled, totp_secret_enc from users where id = $1`, userID).Scan(&on, &enc)
	return on, enc, err
}

// checkGhostCode accepts a current authenticator code of the technician, each code once.
func (m *module) checkGhostCode(ctx context.Context, userID int64, code string) error {
	totpOn, enc, err := m.userTOTP(ctx, userID)
	if err != nil {
		return err
	}
	if !totpOn || len(enc) == 0 {
		return &httpx.Error{Status: http.StatusForbidden, Code: "totp_required",
			Message: "this device's policy asks for an authenticator code, and your account has no two-step sign-in; turn it on in My account first"}
	}
	now := time.Now()
	if m.ghost.codeBlocked(userID, now) {
		return &httpx.Error{Status: http.StatusTooManyRequests, Code: "totp_locked",
			Message: "too many wrong codes; wait ten minutes, then try again"}
	}
	secret, err := m.a.Vault.Open(enc)
	if err != nil {
		return err
	}
	code = strings.TrimSpace(code)
	if !totp.Validate(code, secret) {
		m.ghost.codeFailed(userID, now)
		return &httpx.Error{Status: http.StatusUnauthorized, Code: "totp_invalid", Message: "that code is not valid; wait for the next one"}
	}
	if !m.ghost.useCode(userID, code, now) { // a valid code used a second time: a replay, not a guess
		return &httpx.Error{Status: http.StatusUnauthorized, Code: "totp_invalid", Message: "that code was already used; wait for the next one"}
	}
	return nil
}

// GET /rmm/devices/{id}/ghost: whether Ghost Shell can open here, what the policy allows, and the caller's open workspace.
func (m *module) ghostEligibility(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	d, err := m.ghostDevice(ctx, id)
	if err != nil {
		return err
	}
	pol, ep, err := m.devicePolicyGhost(ctx, id)
	if err != nil {
		return err
	}
	code, reason := m.ghostUnavailable(ctx, d, pol)
	totpOn := false
	if u != nil {
		totpOn, _, _ = m.userTOTP(ctx, u.ID)
	}
	// The ticket picker of the open dialog; the route itself needs only devices.view, so subjects are shown only to
	// technicians who may see tickets.
	tickets := []map[string]any{}
	if u != nil && u.Can("tickets.view") {
		if tickets, err = m.a.QueryMaps(ctx, `select id, number, subject, status, device_id = $2 as this_device from tickets
			where client_id = $1 and status in ('new', 'open', 'on_hold') order by (device_id = $2) desc nulls last, created_at desc limit 50`,
			d.ClientID, id); err != nil {
			return err
		}
	}
	var open any
	if u != nil {
		var wid int64
		err := m.a.DB.QueryRow(ctx, `select id from ghost_workspaces where device_id = $1 and user_id = $2 and closed_at is null
			and expires_at > now() order by id desc limit 1`, id, u.ID).Scan(&wid)
		if err == nil {
			if view, err := m.workspaceView(ctx, wid, u); err == nil {
				open = view
			}
		}
	}
	httpx.OK(w, map[string]any{
		"available": code == "", "code": code, "reason": reason, "totp_enabled": totpOn,
		"policy_name": ghostSource(ep).PolicyName, "policy_id": nilIfZero(ghostSource(ep).PolicyID),
		"policy": map[string]any{"enabled": *pol.Enabled, "read": pol.Read, "write": pol.Write, "terminal": pol.Terminal,
			"require_code": pol.RequireCode, "notice": pol.Notice, "hours": pol.Hours},
		"switches": m.ghostSwitches(ctx),
		"open":     open,
		"tickets":  tickets,
		"device":   map[string]any{"id": d.ID, "name": d.Name, "client_id": d.ClientID, "os": d.OS, "last_user": d.LastUser, "role": d.Role},
	})
	return nil
}

func (m *module) pushGhostOpen(c *agentConn, w *ghostWorkspace) bool {
	msg := map[string]any{"type": "ghost", "action": "open", "workspace_id": w.ID, "generation": w.Generation,
		"technician": w.Technician, "ticket": w.ticketLabel(), "seconds_left": int(time.Until(w.ExpiresAt).Seconds()),
		"read": w.Read, "write": w.Write, "notice": w.Notice}
	if w.Terminal != nil && m.ghostSwitches(context.Background()).Terminal {
		msg["terminal"] = *w.Terminal
	}
	return c.push(msg)
}

// POST /rmm/devices/{id}/ghost {code?, ticket_id?, purpose?}: opens a workspace. The code is an authenticator code, needed
// only when the device's policy asks for one.
func (m *module) openGhost(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Code     string `json:"code"`
		TicketID *int64 `json:"ticket_id"`
		Purpose  string `json:"purpose"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if u == nil {
		return httpx.Unauthorized()
	}
	if u.ViaAPIKey {
		return httpx.Forbidden("Ghost Shell opens only from a signed-in browser session")
	}
	d, err := m.ghostDevice(ctx, id)
	if err != nil {
		return err
	}
	pol, _, err := m.devicePolicyGhost(ctx, id)
	if err != nil {
		return err
	}
	if code, reason := m.ghostUnavailable(ctx, d, pol); code != "" {
		return &httpx.Error{Status: http.StatusConflict, Code: code, Message: reason}
	}
	if pol.RequireCode {
		if err := m.checkGhostCode(ctx, u.ID, in.Code); err != nil {
			return err
		}
	}
	if in.TicketID != nil {
		var ok bool
		if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from tickets where id = $1 and client_id = $2 and status <> 'closed')`,
			*in.TicketID, d.ClientID).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return httpx.BadRequest("the ticket must be an open ticket of this device's client")
		}
	}
	purpose := strings.TrimSpace(in.Purpose)
	if len(purpose) > 500 {
		return httpx.BadRequest("the reason is limited to 500 characters")
	}
	var terminal *string
	if pol.Terminal == "system" {
		t := "system"
		terminal = &t
	}
	expires := time.Now().Add(time.Duration(pol.Hours) * time.Hour)
	var wid int64
	// One open workspace per technician and device (a unique index): an older one is replaced, and its grant and
	// terminals end. Both steps are one transaction, so two opens at the same moment cannot both succeed.
	type replacedWS struct {
		ID         int64
		Generation int
	}
	var replaced []replacedWS
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `update ghost_workspaces set state = 'closed', closed_at = now(), closed_by = $2,
			close_reason = 'replaced by a new workspace' where device_id = $1 and user_id = $2 and closed_at is null returning id, generation`, id, u.ID)
		if err != nil {
			return err
		}
		if replaced, err = pgx.CollectRows(rows, pgx.RowToStructByPos[replacedWS]); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `insert into ghost_workspaces(device_id, client_id, user_id, ticket_id, purpose, read_panels, write_panels,
			terminal, notice, expires_at) values($1, $2, $3, $4, nullif($5, ''), $6, $7, $8, $9, $10) returning id`,
			id, d.ClientID, u.ID, in.TicketID, purpose, pol.Read, pol.Write, terminal, pol.Notice == "tray", expires).Scan(&wid)
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return httpx.Conflict("another Ghost Shell workspace is being opened on this device; try again")
	}
	if err != nil {
		return err
	}
	for _, old := range replaced {
		m.ghost.endTerms(old.ID, "replaced by a new workspace")
		m.hub.sendTo(id, map[string]any{"type": "ghost", "action": "close", "workspace_id": old.ID, "generation": old.Generation,
			"reason": "replaced by a new workspace"})
	}
	ws, err := m.loadWorkspace(ctx, wid)
	if err != nil {
		return err
	}
	answer := make(chan ghostStateFrame, 1)
	m.ghost.mu.Lock()
	m.ghost.opens[wid] = answer
	m.ghost.mu.Unlock()
	defer func() {
		m.ghost.mu.Lock()
		delete(m.ghost.opens, wid)
		m.ghost.mu.Unlock()
	}()
	c := m.hub.get(id)
	if c == nil || !m.pushGhostOpen(c, ws) {
		m.closeWorkspaceRow(context.Background(), wid, 0, "the device went offline while opening")
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device went offline"}
	}
	summary := fmt.Sprintf("Opened Ghost Shell on %s%s (read %s; change %s; terminal %s)", d.Name, forTicket(ws.ticketLabel()),
		panelList(pol.Read), panelList(pol.Write), map[bool]string{true: "as SYSTEM", false: "off"}[terminal != nil])
	m.a.Audit(r, "ghost_open", "device", id, d.ClientID, summary)
	m.a.LogActivity(ctx, app.Activity{DeviceID: id, UserID: u.ID, Kind: "ghost.opened", Message: u.Name + " " + lowerFirst(summary),
		Data: map[string]any{"workspace_id": wid}})

	timeout := time.NewTimer(ghostOpenWait)
	defer timeout.Stop()
	select {
	case st := <-answer:
		if st.State != "ready" {
			msg := "the device refused the workspace"
			if st.Error != "" {
				msg += ": " + st.Error
			}
			m.closeWorkspaceRow(context.Background(), wid, 0, msg)
			return &httpx.Error{Status: http.StatusConflict, Code: "PolicyDenied", Message: msg}
		}
	case <-c.done:
		m.closeWorkspaceRow(context.Background(), wid, 0, "the device went offline while opening")
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device went offline"}
	case <-timeout.C:
		m.closeWorkspaceRow(context.Background(), wid, 0, "the device did not answer in time")
		c.push(map[string]any{"type": "ghost", "action": "close", "workspace_id": wid, "generation": ws.Generation})
		return &httpx.Error{Status: http.StatusGatewayTimeout, Code: "SessionUnavailable", Message: "the device did not answer in time"}
	case <-r.Context().Done():
		return nil
	}
	view, err := m.workspaceView(ctx, wid, u)
	if err != nil {
		return err
	}
	httpx.OK(w, view)
	return nil
}

func forTicket(label string) string {
	if label == "" {
		return ""
	}
	return " for ticket " + label
}

func panelList(p []string) string {
	if len(p) == 0 {
		return "nothing"
	}
	return strings.Join(p, ", ")
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// closeWorkspaceRow marks a workspace closed and ends its terminals for the browser. It reports whether it was open.
func (m *module) closeWorkspaceRow(ctx context.Context, wid, byUser int64, reason string) bool {
	tag, err := m.a.DB.Exec(ctx, `update ghost_workspaces set state = 'closed', closed_at = now(), closed_by = nullif($2, 0), close_reason = $3
		where id = $1 and closed_at is null`, wid, byUser, reason)
	if err != nil {
		slog.Warn("close ghost workspace", "workspace", wid, "err", err)
		return false
	}
	m.ghost.endTerms(wid, reason)
	endFileTransfers(wid, "the workspace closed: "+reason)
	return tag.RowsAffected() > 0
}

// GET /rmm/ghost/{wid}
func (m *module) getGhost(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "wid")
	if err != nil {
		return err
	}
	view, err := m.workspaceView(r.Context(), id, auth.From(r.Context()))
	if err != nil {
		return err
	}
	httpx.OK(w, view)
	return nil
}

// GET /rmm/ghost?state=open|recent&client_id=: open workspaces across clients (or the most recent ones).
func (m *module) listGhost(w http.ResponseWriter, r *http.Request) error {
	where := "g.closed_at is null and g.expires_at > now()"
	order := "g.created_at desc"
	if r.URL.Query().Get("state") == "recent" {
		where = "true"
	}
	args := []any{}
	if cid, ok := httpx.QInt64(r, "client_id"); ok {
		args = append(args, cid)
		where += " and g.client_id = $1"
	}
	if c := access.FilterArgs(r, "g.client_id", &args, false); c != "true" {
		where += " and " + c
	}
	limit := httpx.QInt(r, "limit", 100, 1, 500)
	rows, err := m.a.QueryMaps(r.Context(), "select "+ghostWorkspaceCols+ghostWorkspaceFrom+" where "+where+" order by "+order+
		" limit "+strconv.Itoa(limit), args...)
	if err != nil {
		return err
	}
	u := auth.From(r.Context())
	for _, row := range rows {
		m.decorateWorkspace(row, u)
	}
	httpx.OK(w, map[string]any{"items": rows, "total": len(rows)})
	return nil
}

// POST /rmm/ghost/{wid}/renew: another policy length from now.
func (m *module) renewGhost(w http.ResponseWriter, r *http.Request) error {
	ws, _, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	pol, _, err := m.devicePolicyGhost(ctx, ws.DeviceID)
	if err != nil {
		return err
	}
	if !*pol.Enabled {
		return &httpx.Error{Status: http.StatusConflict, Code: "PolicyDenied", Message: "Ghost Shell is now off in this device's policy"}
	}
	if !m.ghostSwitches(ctx).HostTools {
		return &httpx.Error{Status: http.StatusConflict, Code: "PolicyDenied", Message: "an administrator has turned Ghost Shell off"}
	}
	expires := time.Now().Add(time.Duration(pol.Hours) * time.Hour)
	tag, err := m.a.DB.Exec(ctx, `update ghost_workspaces set expires_at = $2 where id = $1 and closed_at is null and expires_at > now()`, ws.ID, expires)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return &httpx.Error{Status: http.StatusConflict, Code: "ControlExpired", Message: "this workspace is closed"}
	}
	m.hub.sendTo(ws.DeviceID, map[string]any{"type": "ghost", "action": "renew", "workspace_id": ws.ID, "generation": ws.Generation,
		"seconds_left": int(time.Until(expires).Seconds())})
	m.a.Audit(r, "ghost_renew", "device", ws.DeviceID, ws.ClientID, fmt.Sprintf("Renewed Ghost Shell workspace %d for %d hours", ws.ID, pol.Hours))
	view, err := m.workspaceView(ctx, ws.ID, auth.From(ctx))
	if err != nil {
		return err
	}
	httpx.OK(w, view)
	return nil
}

func (m *module) endGhost(w http.ResponseWriter, r *http.Request, revoke bool) error {
	id, err := httpx.ID(r, "wid")
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if u == nil {
		return httpx.Unauthorized()
	}
	var in struct {
		Reason string `json:"reason"`
	}
	_ = httpx.Decode(r, &in)
	ws, err := m.loadWorkspace(ctx, id)
	if err != nil {
		return err
	}
	if !revoke && ws.UserID != u.ID && !u.IsAdmin() {
		return httpx.Forbidden("only the technician who opened this workspace, or an administrator, can end it")
	}
	reason := "ended by " + u.Name
	if revoke {
		reason = "revoked by " + u.Name
		if s := strings.TrimSpace(in.Reason); s != "" {
			reason += ": " + truncate(s, 300)
		}
	}
	if m.closeWorkspaceRow(ctx, id, u.ID, reason) {
		m.hub.sendTo(ws.DeviceID, map[string]any{"type": "ghost", "action": "close", "workspace_id": id, "generation": ws.Generation,
			"reason": reason})
		action := map[bool]string{true: "ghost_revoke", false: "ghost_close"}[revoke]
		m.a.Audit(r, action, "device", ws.DeviceID, ws.ClientID, fmt.Sprintf("Ghost Shell workspace %d (%s) %s", id, ws.Technician, reason))
		m.a.LogActivity(ctx, app.Activity{DeviceID: ws.DeviceID, UserID: u.ID, Kind: "ghost.closed",
			Message: fmt.Sprintf("Ghost Shell workspace of %s %s", ws.Technician, reason), Data: map[string]any{"workspace_id": id}})
	}
	view, err := m.workspaceView(ctx, id, u)
	if err != nil {
		return err
	}
	httpx.OK(w, view)
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// ---------------------------------------------------------------- operations

func describeChange(op string, params, expect map[string]any) string {
	if strings.HasPrefix(op, "registry.") {
		return describeRegistryChange(op, params, expect)
	}
	if strings.HasPrefix(op, "files.") {
		return describeFileChange(op, params, expect)
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	num := func(m map[string]any, k string) string {
		if f, ok := m[k].(float64); ok {
			return strconv.FormatInt(int64(f), 10)
		}
		return "?"
	}
	switch op {
	case "services.control":
		name := str(params, "name")
		switch str(params, "action") {
		case "set_startup":
			return "Set the startup type of service " + name + " to " + str(params, "startup")
		case "start":
			return "Start service " + name
		case "stop":
			return "Stop service " + name
		default:
			return "Restart service " + name
		}
	case "printers.job_control":
		verb := map[string]string{"cancel": "Cancel", "pause": "Pause", "resume": "Resume", "restart": "Restart"}[str(params, "action")]
		if verb == "" {
			verb = "Change"
		}
		s := fmt.Sprintf("%s job %s on %s", verb, num(params, "job_id"), str(params, "printer"))
		// A printer a user connected for themselves: the change goes through their tray helper.
		if u := str(params, "user"); u != "" {
			s += " (" + u + "'s printer)"
		}
		return s
	case "printers.restart_spooler":
		return "Restart the print spooler"
	case "processes.kill":
		s := "End process " + num(params, "pid")
		if n := str(expect, "name"); n != "" {
			s += " (" + n + ")"
		}
		return s
	}
	return op
}

func (m *module) pushCall(c *agentConn, ws *ghostWorkspace, requestID, op, opID string, params, expect json.RawMessage, checkOnly bool) bool {
	msg := map[string]any{"type": "ghost_call", "request_id": requestID, "workspace_id": ws.ID, "generation": ws.Generation,
		"operation": op}
	if len(params) > 0 {
		msg["params"] = params
	}
	if len(expect) > 0 && string(expect) != "null" {
		msg["expect"] = expect
	}
	if opID != "" {
		msg["op_id"] = opID
		msg["check_only"] = checkOnly
	}
	return c.push(msg)
}

func rawOrNull(b json.RawMessage) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

// POST /rmm/ghost/{wid}/call {operation, params?, expect?}: one typed operation in the workspace.
func (m *module) callGhost(w http.ResponseWriter, r *http.Request) error {
	// The body is read before anything can refuse the request, so a refusal never leaves it unread.
	var in struct {
		Operation string          `json:"operation"`
		Params    json.RawMessage `json:"params"`
		Expect    json.RawMessage `json:"expect"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ws, u, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	op, ok := ghostOps[in.Operation]
	if !ok {
		return httpx.BadRequest("unknown operation")
	}
	if len(in.Params) > ghostMaxParams || len(in.Expect) > ghostMaxParams {
		return httpx.BadRequest("parameters are limited to 64 KiB")
	}
	if err := ghostPanelAllowed(ws, in.Operation); err != nil {
		return err
	}
	call := ghostSend{operation: in.Operation, params: in.Params, expect: in.Expect}
	if op.panel == "registry" {
		if err := registryCall(in.Operation, in.Params); err != nil {
			return err
		}
		if op.change {
			call.meta = registryCallMeta(in.Operation, in.Params, in.Expect)
		}
	}
	if op.panel == "files" {
		if call.wait, err = m.filesCall(r.Context(), ws, in.Operation, in.Params); err != nil {
			return err
		}
	}
	return m.sendGhost(w, r, ws, u, call)
}

// ghostPanelAllowed refuses an operation whose panel the workspace does not include, or a change to a read-only panel.
func ghostPanelAllowed(ws *ghostWorkspace, operation string) error {
	op, ok := ghostOps[operation]
	if !ok {
		return httpx.BadRequest("unknown operation")
	}
	if !slices.Contains(ws.Read, op.panel) {
		return &httpx.Error{Status: http.StatusForbidden, Code: "PolicyDenied", Message: "the " + op.panel + " panel is not allowed in this workspace"}
	}
	if op.change && !slices.Contains(ws.Write, op.panel) {
		return &httpx.Error{Status: http.StatusForbidden, Code: "PolicyDenied", Message: "the " + op.panel + " panel is read-only in this workspace"}
	}
	return nil
}

// ghostSend is one operation on its way to the device, after the checks of the route that sends it.
type ghostSend struct {
	operation      string
	params, expect json.RawMessage
	summary        string         // the change's line in the record; describeChange when empty
	meta           map[string]any // audit details of a change, or nil
	wait           time.Duration  // how long a read may take; ghostReadWait when zero
}

// sendGhost sends an operation in a workspace and answers with the device's result. A change is recorded and audited
// before it is sent; a change that cannot be recorded is not sent (SEC-08).
func (m *module) sendGhost(w http.ResponseWriter, r *http.Request, ws *ghostWorkspace, u *auth.User, s ghostSend) error {
	if err := ghostPanelAllowed(ws, s.operation); err != nil {
		return err
	}
	op := ghostOps[s.operation]
	ctx := r.Context()
	if !m.ghostSwitches(ctx).HostTools {
		return &httpx.Error{Status: http.StatusConflict, Code: "PolicyDenied", Message: "an administrator has turned Ghost Shell off"}
	}
	c := m.hub.get(ws.DeviceID)
	if c == nil {
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	requestID, err := randomID("r-")
	if err != nil {
		return err
	}
	var opID string
	if op.change {
		opID, err = randomID("op-")
		if err != nil {
			return err
		}
		summary := s.summary
		if summary == "" {
			var params, expect map[string]any
			_ = json.Unmarshal(s.params, &params)
			_ = json.Unmarshal(s.expect, &expect)
			summary = describeChange(s.operation, params, expect)
		}
		// The record comes first: a change that cannot be recorded is not sent (SEC-08).
		if _, err := m.a.DB.Exec(ctx, `insert into ghost_operations(op_id, workspace_id, device_id, user_id, operation, summary, params, expect)
			values($1, $2, $3, $4, $5, $6, coalesce($7::text::jsonb, '{}'), $8::text::jsonb)`,
			opID, ws.ID, ws.DeviceID, u.ID, s.operation, summary, nullableJSON(s.params), nullableJSON(s.expect)); err != nil {
			return fmt.Errorf("record ghost change: %w", err)
		}
		text := summary + " through Ghost Shell" + forTicket(ws.ticketLabel()) + " (" + opID + ")"
		if s.meta != nil {
			s.meta["op_id"] = opID
			m.a.AuditMeta(r, "ghost_change", "device", ws.DeviceID, ws.ClientID, text, s.meta)
		} else {
			m.a.Audit(r, "ghost_change", "device", ws.DeviceID, ws.ClientID, text)
		}
	}
	answer := m.ghost.waitCall(requestID, ws.DeviceID)
	defer m.ghost.forgetCall(requestID)
	if !m.pushCall(c, ws, requestID, s.operation, opID, s.params, s.expect, false) {
		if op.change {
			m.finishOperation(context.Background(), ws.DeviceID, ghostResultFrame{OpID: opID, Status: "failed", Error: "the device went offline before it got the change"})
		}
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	wait := ghostReadWait
	if op.change {
		wait = ghostChangeWait
	} else if s.wait > 0 {
		wait = s.wait
	}
	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	select {
	case res := <-answer:
		httpx.OK(w, map[string]any{"status": res.Status, "error": nullIfEmpty(res.Error), "result": rawOrNull(res.Result), "op_id": nullIfEmpty(opID)})
	case <-c.done:
		status := "outcome_unknown"
		if !op.change {
			status = "failed"
		}
		httpx.OK(w, map[string]any{"status": status, "error": "the device went offline before it answered", "op_id": nullIfEmpty(opID)})
	case <-timeout.C:
		if op.change {
			// Still running on the device; its answer is stored when it arrives.
			_, _ = m.a.DB.Exec(context.Background(), `update ghost_operations set status = 'running' where op_id = $1 and status = 'pending'`, opID)
			httpx.OK(w, map[string]any{"status": "running", "error": "the device has not finished yet", "op_id": opID})
		} else {
			return &httpx.Error{Status: http.StatusGatewayTimeout, Code: "ghost_timeout", Message: "the device did not answer in time"}
		}
	case <-r.Context().Done():
	}
	return nil
}

func nullableJSON(b json.RawMessage) *string {
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	s := string(b)
	return &s
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

var ghostFinal = map[string]bool{"ok": true, "stale": true, "refused": true, "failed": true, "outcome_unknown": true}

// finishOperation stores an answer to a change (it may arrive long after the browser stopped waiting).
func (m *module) finishOperation(ctx context.Context, deviceID int64, res ghostResultFrame) {
	if res.OpID == "" {
		return
	}
	status := res.Status
	if status == "not_found" {
		status = "pending" // nothing reached the device; it stays as it was
	}
	if !ghostFinal[status] && status != "running" && status != "pending" {
		status = "failed"
	}
	var result *string
	if len(res.Result) > 0 && string(res.Result) != "null" {
		s := string(res.Result)
		result = &s
	}
	var operation, summary, technician, before string
	err := m.a.DB.QueryRow(ctx, `select o.operation, o.summary, coalesce(u.name, 'a former user'), o.status from ghost_operations o
		left join users u on u.id = o.user_id where o.op_id = $1 and o.device_id = $2`, res.OpID, deviceID).
		Scan(&operation, &summary, &technician, &before)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			slog.Warn("read ghost change", "op", res.OpID, "err", err)
		}
		return
	}
	wasFinal := ghostFinal[before]
	if wasFinal && !ghostFinal[status] {
		return // a late "running" never overwrites an outcome
	}
	if _, err := m.a.DB.Exec(ctx, `update ghost_operations set status = $3, error = nullif($4, ''), result = $5::text::jsonb,
		finished_at = case when $3 in ('ok', 'stale', 'refused', 'failed', 'outcome_unknown') then coalesce(finished_at, now()) end
		where op_id = $1 and device_id = $2`, res.OpID, deviceID, status, truncate(res.Error, 1000), result); err != nil {
		slog.Warn("store ghost change result", "op", res.OpID, "err", err)
		return
	}
	if ghostFinal[status] && !wasFinal {
		words := map[string]string{"ok": "done", "stale": "not changed: the state had moved on", "refused": "refused",
			"failed": "failed", "outcome_unknown": "outcome unknown, not run again"}
		severity := map[string]string{"ok": "success", "stale": "warning", "refused": "warning", "failed": "error", "outcome_unknown": "warning"}
		msg := fmt.Sprintf("Ghost Shell: %s (%s): %s", summary, technician, words[status])
		if res.Error != "" && status != "ok" {
			msg += ". " + truncate(res.Error, 200)
		}
		if operation == "files.empty" && status == "ok" {
			msg += emptyLeftText(res.Result)
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "ghost.change", Severity: severity[status], Message: msg,
			Data: map[string]any{"op_id": res.OpID}})
		m.auditRegistryOutcome(ctx, deviceID, res.OpID, status, res.Error, res.Result)
	}
}

// GET /rmm/ghost/{wid}/operations: the changes made in a workspace, newest first.
func (m *module) ghostOperations(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "wid")
	if err != nil {
		return err
	}
	// A registry change's export and undo can be large; the registry routes serve them one change at a time.
	rows, err := m.a.QueryMaps(r.Context(), `select o.op_id, o.operation, o.summary, o.status, o.error,
		case when o.operation like 'registry.%' then o.result - 'reg' - 'undo' else o.result end as result,
		coalesce(o.operation like 'registry.%' and o.status = 'ok' and jsonb_typeof(o.result->'undo') = 'object', false) as can_undo,
		o.expect, o.created_at, o.finished_at, u.name as technician from ghost_operations o left join users u on u.id = o.user_id
		where o.workspace_id = $1 order by o.created_at desc limit 200`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": rows, "total": len(rows)})
	return nil
}

// POST /rmm/ghost/{wid}/operations/{op}/check: asks the device what became of a change. Nothing is run.
func (m *module) checkGhostOperation(w http.ResponseWriter, r *http.Request) error {
	ws, _, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	opID := chi.URLParam(r, "op")
	var operation string
	err = m.a.DB.QueryRow(r.Context(), `select operation from ghost_operations where op_id = $1 and workspace_id = $2`, opID, ws.ID).Scan(&operation)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("change")
	}
	if err != nil {
		return err
	}
	c := m.hub.get(ws.DeviceID)
	if c == nil {
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	requestID, err := randomID("r-")
	if err != nil {
		return err
	}
	answer := m.ghost.waitCall(requestID, ws.DeviceID)
	defer m.ghost.forgetCall(requestID)
	if !m.pushCall(c, ws, requestID, operation, opID, nil, nil, true) {
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	timeout := time.NewTimer(ghostReadWait)
	defer timeout.Stop()
	select {
	case res := <-answer:
		httpx.OK(w, map[string]any{"status": res.Status, "error": nullIfEmpty(res.Error), "result": rawOrNull(res.Result), "op_id": opID})
	case <-timeout.C:
		return &httpx.Error{Status: http.StatusGatewayTimeout, Code: "ghost_timeout", Message: "the device did not answer in time"}
	case <-c.done:
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device went offline"}
	case <-r.Context().Done():
	}
	return nil
}

// ---------------------------------------------------------------- terminal

func (m *module) ownTerm(r *http.Request) (*ghostWorkspace, *ghostTerm, error) {
	ws, _, err := m.ownWorkspace(r)
	if err != nil {
		return nil, nil, err
	}
	tid := chi.URLParam(r, "tid")
	m.ghost.mu.Lock()
	t := m.ghost.terms[tid]
	m.ghost.mu.Unlock()
	if t == nil || t.workspaceID != ws.ID {
		return nil, nil, httpx.NotFound("terminal")
	}
	return ws, t, nil
}

// liveTerm is ownTerm for what drives a terminal (input, the typing lease, resizing): the workspace must still allow
// the terminal, the kill switch must be on, and the terminal must not have ended. Closing needs only ownTerm.
func (m *module) liveTerm(r *http.Request) (*ghostWorkspace, *ghostTerm, error) {
	ws, t, err := m.ownTerm(r)
	if err != nil {
		return nil, nil, err
	}
	if ws.Terminal == nil {
		return nil, nil, &httpx.Error{Status: http.StatusForbidden, Code: "PolicyDenied", Message: "the terminal is not allowed in this workspace"}
	}
	if !m.ghostSwitches(r.Context()).Terminal {
		return nil, nil, &httpx.Error{Status: http.StatusConflict, Code: "PolicyDenied", Message: "an administrator has turned the Ghost Shell terminal off"}
	}
	t.mu.Lock()
	running := t.state == "open" || t.state == "starting"
	t.mu.Unlock()
	if !running {
		return nil, nil, httpx.Conflict("this terminal has ended")
	}
	return ws, t, nil
}

func (m *module) termFrame(ws *ghostWorkspace, termID, action string, extra map[string]any) map[string]any {
	msg := map[string]any{"type": "ghost_term", "workspace_id": ws.ID, "generation": ws.Generation, "term_id": termID, "action": action}
	for k, v := range extra {
		msg[k] = v
	}
	return msg
}

// ghostUserContextCap is the agent capability for terminals with the signed-in user's context.
const ghostUserContextCap = "ghost_user_context"

// POST /rmm/ghost/{wid}/terminals {shell, context, cols, rows}: starts a terminal on the device. The shell always runs
// as SYSTEM and starts in System32; context "user" adds the signed-in user's registry as HKCU: and names their
// profile folder in ITKJ_USER_PROFILE.
func (m *module) openGhostTerm(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Shell   string `json:"shell"`
		Context string `json:"context"`
		Cols    int    `json:"cols"`
		Rows    int    `json:"rows"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ws, u, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	if in.Shell != "cmd" {
		in.Shell = "powershell"
	}
	switch in.Context {
	case "", "system":
		in.Context = "system"
	case "user":
	default:
		return httpx.BadRequest("context must be system or user")
	}
	ctx := r.Context()
	if ws.Terminal == nil {
		return &httpx.Error{Status: http.StatusForbidden, Code: "PolicyDenied", Message: "the terminal is not allowed in this workspace"}
	}
	if !m.ghostSwitches(ctx).Terminal {
		return &httpx.Error{Status: http.StatusConflict, Code: "PolicyDenied", Message: "an administrator has turned the Ghost Shell terminal off"}
	}
	open := 0
	for _, t := range m.ghost.termsOf(ws.ID) {
		t.mu.Lock()
		if t.state == "open" || t.state == "starting" {
			open++
		}
		t.mu.Unlock()
	}
	if open >= ghostTermsPerDesk {
		return httpx.Conflict("two terminals are already open in this workspace")
	}
	c := m.hub.get(ws.DeviceID)
	if c == nil {
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	// An older agent would ignore the context and start a plain SYSTEM shell, so it is refused instead.
	if in.Context == "user" && !c.caps[ghostUserContextCap] {
		return &httpx.Error{Status: http.StatusConflict, Code: "UnsupportedAgent",
			Message: "the device's agent cannot start a terminal with the signed-in user's context; it needs agent 0.1.17 or later"}
	}
	tid, err := randomID("t-")
	if err != nil {
		return err
	}
	t := &ghostTerm{id: tid, workspaceID: ws.ID, deviceID: ws.DeviceID, userID: u.ID, state: "starting", context: in.Context,
		wake: make(chan struct{}), created: time.Now()}
	m.ghost.mu.Lock()
	m.ghost.terms[tid] = t
	m.ghost.mu.Unlock()
	c.push(m.termFrame(ws, tid, "open", map[string]any{"shell": in.Shell, "context": in.Context,
		"cols": min(max(in.Cols, 20), 500), "rows": min(max(in.Rows, 5), 200)}))
	c.push(m.termFrame(ws, tid, "lease", map[string]any{"lease_ms": ghostLeaseMs}))
	shell := map[string]string{"cmd": "Command Prompt", "powershell": "PowerShell"}[in.Shell]
	as := "as SYSTEM"
	if in.Context == "user" {
		as = "as SYSTEM, with the signed-in user's context"
	}
	m.a.Audit(r, "ghost_terminal", "device", ws.DeviceID, ws.ClientID, "Opened a Ghost Shell terminal ("+shell+" "+as+")"+forTicket(ws.ticketLabel()))
	httpx.OK(w, map[string]any{"term_id": tid, "shell": in.Shell, "context": in.Context})
	return nil
}

// POST /rmm/ghost/{wid}/terminals/{tid}/input {data}: base64 of UTF-8 input. Typing also renews the lease.
func (m *module) ghostTermInput(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Data string `json:"data"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ws, t, err := m.liveTerm(r)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(in.Data)
	if err != nil || len(raw) == 0 || len(raw) > ghostMaxInput {
		return httpx.BadRequest("data must be base64 of at most 64 KiB")
	}
	m.hub.sendTo(t.deviceID, m.termFrame(ws, t.id, "lease", map[string]any{"lease_ms": ghostLeaseMs}))
	if !m.hub.sendTo(t.deviceID, m.termFrame(ws, t.id, "input", map[string]any{"data": in.Data})) {
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	httpx.OK(w, map[string]any{})
	return nil
}

// POST /rmm/ghost/{wid}/terminals/{tid}/lease: the browser renews the typing lease every two seconds.
func (m *module) ghostTermLease(w http.ResponseWriter, r *http.Request) error {
	ws, t, err := m.liveTerm(r)
	if err != nil {
		return err
	}
	m.hub.sendTo(t.deviceID, m.termFrame(ws, t.id, "lease", map[string]any{"lease_ms": ghostLeaseMs}))
	httpx.OK(w, map[string]any{"lease_ms": ghostLeaseMs})
	return nil
}

// POST /rmm/ghost/{wid}/terminals/{tid}/resize {cols, rows}
func (m *module) ghostTermResize(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Cols int `json:"cols"`
		Rows int `json:"rows"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ws, t, err := m.liveTerm(r)
	if err != nil {
		return err
	}
	m.hub.sendTo(t.deviceID, m.termFrame(ws, t.id, "resize", map[string]any{"cols": min(max(in.Cols, 20), 500), "rows": min(max(in.Rows, 5), 200)}))
	httpx.OK(w, map[string]any{})
	return nil
}

// POST /rmm/ghost/{wid}/terminals/{tid}/close
func (m *module) ghostTermClose(w http.ResponseWriter, r *http.Request) error {
	ws, t, err := m.ownTerm(r)
	if err != nil {
		return err
	}
	m.hub.sendTo(t.deviceID, m.termFrame(ws, t.id, "close", nil))
	httpx.OK(w, map[string]any{})
	return nil
}

// GET /rmm/ghost/{wid}/terminals/{tid}/output?after=N: output after a cursor, waiting up to 20 seconds for some.
func (m *module) ghostTermOutput(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "wid")
	if err != nil {
		return err
	}
	u := auth.From(r.Context())
	tid := chi.URLParam(r, "tid")
	m.ghost.mu.Lock()
	t := m.ghost.terms[tid]
	m.ghost.mu.Unlock()
	if t == nil || t.workspaceID != id || u == nil || u.ViaAPIKey || t.userID != u.ID {
		return httpx.NotFound("terminal")
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	deadline := time.NewTimer(ghostTermPoll)
	defer deadline.Stop()
	for {
		t.mu.Lock()
		var out []ghostTermChunk
		for _, c := range t.chunks {
			if c.Cursor >= after {
				out = append(out, c)
			}
		}
		lost := len(t.chunks) > 0 && t.chunks[0].Cursor > after && after > 0
		ended := t.state != "open" && t.state != "starting"
		resp := map[string]any{"chunks": out, "cursor": t.next, "state": t.state, "exit_code": t.exitCode,
			"error": nullIfEmpty(t.errMsg), "lost": lost, "context": t.context, "context_user": nullIfEmpty(t.contextUser)}
		wake := t.wake
		t.mu.Unlock()
		if len(out) > 0 || ended {
			if out == nil {
				resp["chunks"] = []ghostTermChunk{}
			}
			httpx.OK(w, resp)
			return nil
		}
		select {
		case <-wake:
		case <-deadline.C:
			resp["chunks"] = []ghostTermChunk{}
			httpx.OK(w, resp)
			return nil
		case <-r.Context().Done():
			return nil
		}
	}
}

// ---------------------------------------------------------------- agent frames

func (m *module) onGhostState(ctx context.Context, c *agentConn, raw []byte) error {
	var st ghostStateFrame
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	// The workspace ID comes from the frame: act only on a workspace of the sending device, so one device cannot end
	// another device's terminals and transfers or answer an open that is waiting for another device.
	var own bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from ghost_workspaces where id = $1 and device_id = $2)`,
		st.WorkspaceID, c.deviceID).Scan(&own); err != nil {
		return err
	}
	if !own {
		return nil
	}
	switch st.State {
	case "ready":
		_, err := m.a.DB.Exec(ctx, `update ghost_workspaces set state = 'ready', ready_at = coalesce(ready_at, now()), error = null
			where id = $1 and device_id = $2 and generation = $3 and closed_at is null`, st.WorkspaceID, c.deviceID, st.Generation)
		if err != nil {
			return err
		}
	case "closed":
		// The agent closed it by itself (expiry on its clock) or answered our close.
		reason := "closed on the device"
		if st.Error != "" {
			reason = truncate(st.Error, 300)
		}
		_, _ = m.a.DB.Exec(ctx, `update ghost_workspaces set state = 'closed', closed_at = now(), close_reason = $3
			where id = $1 and device_id = $2 and closed_at is null`, st.WorkspaceID, c.deviceID, reason)
		m.ghost.endTerms(st.WorkspaceID, reason)
		endFileTransfers(st.WorkspaceID, "the workspace closed: "+reason)
	case "failed":
		_, _ = m.a.DB.Exec(ctx, `update ghost_workspaces set state = 'failed', error = $3 where id = $1 and device_id = $2 and closed_at is null`,
			st.WorkspaceID, c.deviceID, truncate(st.Error, 500))
	}
	m.ghost.mu.Lock()
	ch := m.ghost.opens[st.WorkspaceID]
	m.ghost.mu.Unlock()
	if ch != nil {
		select {
		case ch <- st:
		default:
		}
	}
	return nil
}

func (m *module) onGhostResult(ctx context.Context, c *agentConn, raw []byte) error {
	var res ghostResultFrame
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	if res.OpID != "" {
		m.finishOperation(ctx, c.deviceID, res)
	}
	m.ghost.mu.Lock()
	wt, ok := m.ghost.calls[res.RequestID]
	if ok && wt.deviceID == c.deviceID {
		delete(m.ghost.calls, res.RequestID)
	}
	m.ghost.mu.Unlock()
	if ok && wt.deviceID == c.deviceID {
		wt.ch <- res // buffered, removed above
	}
	return nil
}

func (m *module) onGhostTermOut(_ context.Context, c *agentConn, raw []byte) error {
	var out struct {
		TermID   string `json:"term_id"`
		Seq      uint64 `json:"seq"`
		Data     string `json:"data"`
		State    string `json:"state"`
		ExitCode *int64 `json:"exit_code"`
		Error    string `json:"error"`
		User     string `json:"user"` // with state "open" of a terminal with the user's context
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	m.ghost.mu.Lock()
	t := m.ghost.terms[out.TermID]
	m.ghost.mu.Unlock()
	if t == nil || t.deviceID != c.deviceID {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if out.Data != "" {
		if _, err := base64.StdEncoding.DecodeString(out.Data); err != nil {
			return nil
		}
		if t.agentSeq > 0 && out.Seq > t.agentSeq+1 {
			t.appendLocked(base64.StdEncoding.EncodeToString([]byte("\r\n\x1b[33m[some output was lost while the device was reconnecting]\x1b[0m\r\n")))
		}
		t.agentSeq = max(t.agentSeq, out.Seq)
		t.appendLocked(out.Data)
	}
	if out.State != "" && out.State != t.state {
		t.exitCode = out.ExitCode
		if out.State == "open" {
			t.state = "open"
			if t.context == "user" {
				t.contextUser = truncate(out.User, 200)
			}
			close(t.wake)
			t.wake = make(chan struct{})
		} else {
			t.endLocked(out.State, truncate(out.Error, 500))
		}
	}
	return nil
}

// ghostResume re-sends the grants of a device's open workspaces after it reconnects.
func (m *module) ghostResume(ctx context.Context, c *agentConn) {
	if !c.caps["ghost"] {
		return
	}
	rows, err := m.a.DB.Query(ctx, `select id from ghost_workspaces where device_id = $1 and closed_at is null and expires_at > now()`, c.deviceID)
	if err != nil {
		slog.Warn("resume ghost workspaces", "device", c.deviceID, "err", err)
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return
	}
	for _, id := range ids {
		if ws, err := m.loadWorkspace(ctx, id); err == nil {
			m.pushGhostOpen(c, ws)
			// Terminals that still run there answer the lease; ones that are gone report closed.
			for _, t := range m.ghost.termsOf(id) {
				c.push(m.termFrame(ws, t.id, "lease", map[string]any{"lease_ms": ghostLeaseMs}))
			}
		}
	}
}

// ghostOffline marks a device's open workspaces as reconnecting.
func (m *module) ghostOffline(ctx context.Context, deviceID int64) {
	_, _ = m.a.DB.Exec(ctx, `update ghost_workspaces set state = 'reconnecting' where device_id = $1 and closed_at is null and state = 'ready'`, deviceID)
}

// sweepGhost closes expired workspaces and forgets finished terminals.
func (m *module) sweepGhost(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `update ghost_workspaces set state = 'closed', closed_at = now(), close_reason = 'expired'
		where closed_at is null and expires_at <= now() returning id, device_id, generation`)
	if err != nil {
		slog.Warn("expire ghost workspaces", "err", err)
		return
	}
	type expired struct {
		ID, DeviceID int64
		Generation   int
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[expired])
	if err != nil {
		return
	}
	for _, e := range list {
		m.ghost.endTerms(e.ID, "the workspace expired")
		endFileTransfers(e.ID, "the workspace expired")
		m.hub.sendTo(e.DeviceID, map[string]any{"type": "ghost", "action": "close", "workspace_id": e.ID, "generation": e.Generation,
			"reason": "expired"})
		m.a.LogActivity(ctx, app.Activity{DeviceID: e.DeviceID, Kind: "ghost.closed", Message: "Ghost Shell workspace expired",
			Data: map[string]any{"workspace_id": e.ID}})
	}
	// Ended terminals are kept ten minutes so the browser can read their last output. One the device never
	// started is given two minutes.
	m.ghost.mu.Lock()
	for id, t := range m.ghost.terms {
		t.mu.Lock()
		if t.state == "starting" && time.Since(t.created) > 2*time.Minute {
			t.endLocked("failed", "the device did not start the terminal")
		}
		forget := !t.ended.IsZero() && time.Since(t.ended) > 10*time.Minute
		t.mu.Unlock()
		if forget {
			delete(m.ghost.terms, id)
		}
	}
	m.ghost.mu.Unlock()
}

// ---------------------------------------------------------------- kill switches

// GET /rmm/ghost/settings
func (m *module) getGhostSettings(w http.ResponseWriter, r *http.Request) error {
	httpx.OK(w, m.ghostSwitches(r.Context()))
	return nil
}

// PUT /rmm/ghost/settings {host_tools, terminal} (administrators)
func (m *module) putGhostSettings(w http.ResponseWriter, r *http.Request) error {
	var in ghostSwitches
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	before := m.ghostSwitches(ctx)
	if err := m.a.SetSetting(ctx, ghostSettingKey, in); err != nil {
		return err
	}
	onOff := map[bool]string{true: "on", false: "off"}
	m.a.Audit(r, "update", "setting", ghostSettingKey, 0, fmt.Sprintf("Ghost Shell kill switches: Host tools %s, terminal %s", onOff[in.HostTools], onOff[in.Terminal]))
	// Switching the terminal back on gives it back to the open workspaces whose grant includes it.
	if in.HostTools && !before.Terminal && in.Terminal {
		m.regrantGhost(ctx, "terminal is not null")
	}
	// Switching something off reaches open workspaces now.
	if (before.HostTools && !in.HostTools) || (before.Terminal && !in.Terminal) {
		rows, err := m.a.DB.Query(ctx, `select id from ghost_workspaces where closed_at is null`)
		if err == nil {
			ids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
			for _, id := range ids {
				ws, err := m.loadWorkspace(ctx, id)
				if err != nil {
					continue
				}
				if !in.HostTools {
					if m.closeWorkspaceRow(ctx, id, auth.From(ctx).ID, "Ghost Shell was turned off by an administrator") {
						m.hub.sendTo(ws.DeviceID, map[string]any{"type": "ghost", "action": "close", "workspace_id": id, "generation": ws.Generation})
					}
					continue
				}
				for _, t := range m.ghost.termsOf(id) {
					m.hub.sendTo(ws.DeviceID, m.termFrame(ws, t.id, "close", nil))
				}
				m.ghost.endTerms(id, "an administrator turned the Ghost Shell terminal off")
				// A new generation without the terminal replaces the grant.
				if _, err := m.a.DB.Exec(ctx, `update ghost_workspaces set generation = generation + 1 where id = $1`, id); err == nil {
					if c := m.hub.get(ws.DeviceID); c != nil {
						ws.Generation++
						m.pushGhostOpen(c, ws)
					}
				}
			}
		}
	}
	httpx.OK(w, in)
	return nil
}

// regrantGhost sends open workspaces matching cond (a fixed SQL condition, never input) a new generation of their
// grant, so the agent drops the old one.
func (m *module) regrantGhost(ctx context.Context, cond string) {
	rows, err := m.a.DB.Query(ctx, `update ghost_workspaces set generation = generation + 1
		where closed_at is null and expires_at > now() and `+cond+` returning id`)
	if err != nil {
		slog.Warn("regrant ghost workspaces", "err", err)
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return
	}
	for _, id := range ids {
		if ws, err := m.loadWorkspace(ctx, id); err == nil {
			if c := m.hub.get(ws.DeviceID); c != nil {
				m.pushGhostOpen(c, ws)
			}
		}
	}
}

// reconcileGhost brings open workspaces in line with what their device allows now (deviceID 0: every device). It runs
// after policy, assignment, role, and approval changes. A device that is no longer approved, or whose policy turned
// Ghost Shell off, has its workspaces closed. Otherwise a workspace keeps only the panels, write access, and terminal
// the policy still allows, and never runs longer than the policy's length from now; a narrowed grant is sent to the
// agent as a new generation.
func (m *module) reconcileGhost(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select id from ghost_workspaces where closed_at is null and expires_at > now()
		and ($1::bigint = 0 or device_id = $1)`, deviceID)
	if err != nil {
		slog.Warn("reconcile ghost workspaces", "err", err)
		return
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return
	}
	for _, id := range ids {
		ws, err := m.loadWorkspace(ctx, id)
		if err != nil {
			continue
		}
		d, err := m.ghostDevice(ctx, ws.DeviceID)
		if err != nil {
			continue
		}
		pol, _, err := m.devicePolicyGhost(ctx, ws.DeviceID)
		if err != nil {
			slog.Warn("reconcile ghost workspace", "workspace", id, "err", err)
			continue
		}
		reason := ""
		switch {
		case d.Approval != "approved":
			reason = "the device is no longer approved"
		case !*pol.Enabled:
			reason = "Ghost Shell was turned off in the device's policy"
		}
		if reason != "" {
			if m.closeWorkspaceRow(ctx, id, 0, reason) {
				m.hub.sendTo(ws.DeviceID, map[string]any{"type": "ghost", "action": "close", "workspace_id": id, "generation": ws.Generation,
					"reason": reason})
				m.a.LogActivity(ctx, app.Activity{DeviceID: ws.DeviceID, Kind: "ghost.closed",
					Message: fmt.Sprintf("Ghost Shell workspace of %s closed: %s", ws.Technician, reason), Data: map[string]any{"workspace_id": id}})
			}
			continue
		}
		g := narrowGrant(ws, pol, time.Now())
		if !g.changed {
			continue
		}
		tag, err := m.a.DB.Exec(ctx, `update ghost_workspaces set read_panels = $2, write_panels = $3, terminal = $4, expires_at = $5,
			generation = generation + 1 where id = $1 and closed_at is null`, id, g.read, g.write, g.terminal, g.expires)
		if err != nil || tag.RowsAffected() == 0 {
			continue
		}
		if ws.Terminal != nil && g.terminal == nil {
			for _, t := range m.ghost.termsOf(id) {
				m.hub.sendTo(ws.DeviceID, m.termFrame(ws, t.id, "close", nil))
			}
			m.ghost.endTerms(id, "the device's policy turned the Ghost Shell terminal off")
		}
		if fresh, err := m.loadWorkspace(ctx, id); err == nil {
			if c := m.hub.get(ws.DeviceID); c != nil {
				m.pushGhostOpen(c, fresh)
			}
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: ws.DeviceID, Kind: "ghost.narrowed",
			Message: fmt.Sprintf("Ghost Shell workspace of %s narrowed to what the device's policy allows now", ws.Technician),
			Data:    map[string]any{"workspace_id": id}})
	}
}

type ghostGrant struct {
	read, write []string
	terminal    *string
	expires     time.Time
	changed     bool
}

// narrowGrant is a workspace's grant cut down to what the policy allows now: nothing is ever added.
func narrowGrant(ws *ghostWorkspace, pol GhostPolicy, now time.Time) ghostGrant {
	g := ghostGrant{read: []string{}, write: []string{}, terminal: ws.Terminal, expires: ws.ExpiresAt}
	for _, p := range ws.Read {
		if slices.Contains(pol.Read, p) {
			g.read = append(g.read, p)
		}
	}
	for _, p := range ws.Write {
		if slices.Contains(pol.Write, p) && slices.Contains(g.read, p) {
			g.write = append(g.write, p)
		}
	}
	if pol.Terminal != "system" {
		g.terminal = nil
	}
	if limit := now.Add(time.Duration(pol.Hours) * time.Hour); g.expires.After(limit) {
		g.expires = limit
	}
	g.changed = len(g.read) != len(ws.Read) || len(g.write) != len(ws.Write) || (ws.Terminal != nil) != (g.terminal != nil) || !g.expires.Equal(ws.ExpiresAt)
	return g
}

// ghostSource is the policy that supplies the device's Ghost Shell settings (the strongest one when none sets them).
func ghostSource(ep *effectivePolicy) policyLayer {
	if l := ep.sourceOf("ghost"); l != nil && l.Kind != "overrides" {
		return *l
	}
	return policyLayer{PolicyID: ep.PolicyID, PolicyName: ep.PolicyName}
}
