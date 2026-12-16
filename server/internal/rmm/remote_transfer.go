package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// File transfer for a connected session (lab run of review pass 3, finding 2).
//
// The viewer opens file transfer as a connection of its own, and every new connection needs a device that is armed
// and a token that has not expired. Both last only session_ttl_seconds, while a connected session can go on for
// hours. So a technician who wants to move files later asks IT-Kajigger: the device is armed again for the same
// session ID with a new one-session password, and once the agent answers, the technician's viewer gets a
// file-transfer link with a fresh token for that session. The module stamps the new connection with the same session
// ID, so its reports land on the session that is already connected and leave its status alone.
//
// The request waits for the agent's answer (remoteArmTimeout at most, usually about a second). The password lives
// only in this request, the arm message, and the link in the response: nothing about it is stored, logged, or
// written to the audit log or the activity feed.

// remoteArmAnswer is the agent's answer to the arm message of a file transfer request (agent protocol 9.3).
type remoteArmAnswer struct {
	armed    bool
	moduleID string // digits; set when armed
	reason   string // why it was not armed, as the agent said it; set when not armed
}

// remoteTransferWait is a file transfer request waiting for the agent's answer.
type remoteTransferWait struct {
	sessionID string
	answer    chan remoteArmAnswer // buffered: the answer is never waited on by the one who sends it
}

// remoteTransfers holds the waiting file transfer requests, at most one per device: two at once would each replace
// the other's password on the device. The zero value is ready to use.
type remoteTransfers struct {
	mu       sync.Mutex
	byDevice map[int64]*remoteTransferWait
}

// start registers a request for the device. It returns nil when the device already has one waiting.
func (rt *remoteTransfers) start(deviceID int64, sessionID string) *remoteTransferWait {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.byDevice == nil {
		rt.byDevice = map[int64]*remoteTransferWait{}
	}
	if rt.byDevice[deviceID] != nil {
		return nil
	}
	w := &remoteTransferWait{sessionID: sessionID, answer: make(chan remoteArmAnswer, 1)}
	rt.byDevice[deviceID] = w
	return w
}

// finish removes the request if it is still the device's.
func (rt *remoteTransfers) finish(deviceID int64, w *remoteTransferWait) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.byDevice[deviceID] == w {
		delete(rt.byDevice, deviceID)
	}
}

// answer hands an arm answer to the device's waiting request for that session. It reports whether there was one.
// Only the device's own agent can answer: the lookup is by the device the answer came from.
func (rt *remoteTransfers) answer(deviceID int64, sessionID string, a remoteArmAnswer) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	w := rt.byDevice[deviceID]
	if w == nil || w.sessionID != sessionID {
		return false
	}
	delete(rt.byDevice, deviceID)
	w.answer <- a
	return true
}

// cancel ends the device's waiting request, whatever its session, with reason.
func (rt *remoteTransfers) cancel(deviceID int64, reason string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if w := rt.byDevice[deviceID]; w != nil {
		delete(rt.byDevice, deviceID)
		w.answer <- remoteArmAnswer{reason: reason}
	}
}

// transferMode is the mode the device is armed in for a file transfer connection: the session's own mode, or prompt
// when the device's policy asks the signed-in user now (someone signed in during an unattended session, under
// prompt_if_signed_in, say). refusal is "" when that can work, otherwise a sentence for the technician.
func transferMode(sessionMode, access string, signedIn bool) (mode, refusal string) {
	mode, _, refusal = resolveRemoteMode(access, "", signedIn)
	if sessionMode == "prompt" {
		mode = "prompt"
	}
	if mode == "prompt" && !signedIn {
		return "", "Nobody is signed in on the device to accept the file transfer connection."
	}
	return mode, refusal
}

// sentence makes a reason from the agent ("nobody is signed in to accept the connection") a sentence.
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	first, size := utf8.DecodeRuneInString(s)
	s = string(unicode.ToUpper(first)) + s[size:]
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "!") && !strings.HasSuffix(s, "?") {
		s += "."
	}
	return s
}

// POST /rmm/remote/sessions/{id}/transfer: open file transfer for a connected session. Only the technician who
// started the session, only while it is connected, only when the device's policy allows file transfer, and only
// while the device is online -> {launch_url, mode, viewer: {published, version, download_url}}. See the top of this
// file.
func (m *module) transferRemoteSession(w http.ResponseWriter, r *http.Request) error {
	drainBody(r)
	id, err := m.sessionID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	m.sweepRemoteSessions(context.WithoutCancel(ctx))
	key, err := m.remoteTokenKey(ctx)
	if err != nil {
		return err
	}
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}

	var (
		userID                                        *int64
		clientRef                                     *int64
		deviceID                                      int64
		status, sessionMode, moduleID, name, approval string
		rawReport, rawUsers                           []byte
	)
	err = m.a.DB.QueryRow(ctx, `select s.user_id, s.status, s.mode, coalesce(s.module_id, ''), s.device_id, s.client_id,
			coalesce(d.display_name, d.hostname), d.approval, d.remote, coalesce(d.metrics -> 'logged_in_users', '[]'::jsonb)
		from remote_sessions s join devices d on d.id = s.device_id where s.id = $1::text::uuid`, id).
		Scan(&userID, &status, &sessionMode, &moduleID, &deviceID, &clientRef, &name, &approval, &rawReport, &rawUsers)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("remote session")
	}
	if err != nil {
		return err
	}
	var clientID int64
	if clientRef != nil {
		clientID = *clientRef
	}
	if userID == nil || *userID != u.ID {
		return httpx.Forbidden("Only the technician who started this session can open file transfer for it.")
	}
	switch status {
	case "connected":
	case "arming", "armed", "launched":
		return remoteConflict("not_connected", "This session has not connected yet. File transfer can be opened here once it is connected.")
	default:
		return remoteConflict("session_over", "This session is no longer active. Start a new one.")
	}
	moduleID = digitsOnly(moduleID)
	if moduleID == "" {
		return remoteConflict("session_over", "The device did not report its remote ID for this session. Start a new session.")
	}
	if approval != "approved" {
		return remoteConflict("device_not_approved", "The device has not been approved.")
	}
	if !m.hub.online(deviceID) {
		return remoteConflict("device_offline", "The device is offline.")
	}
	if !ri.Ready {
		return remoteConflict("remote_not_ready", "Remote access is not ready on this server. "+ri.NotReadyReason)
	}
	ep, err := m.resolvePolicy(ctx, deviceID)
	if err != nil {
		return err
	}
	rp := ep.Cfg.remote()
	if !rp.Enabled {
		return remoteConflict("remote_not_ready", "Remote access is turned off in this device's policy.")
	}
	if !rp.FileTransfer {
		return remoteConflict("file_transfer_off", "This device's policy does not allow file transfer.")
	}
	var report *remoteReport
	_ = json.Unmarshal(rawReport, &report)
	if !report.running() {
		return remoteConflict("remote_not_ready", "ITKJ Remote is not running on this device right now.")
	}
	var users []string
	_ = json.Unmarshal(rawUsers, &users)
	signedIn := false
	for _, user := range users {
		signedIn = signedIn || strings.TrimSpace(user) != ""
	}
	mode, refusal := transferMode(sessionMode, rp.Access, signedIn)
	if refusal != "" {
		return &httpx.Error{Status: http.StatusBadRequest, Code: "nobody_signed_in", Message: refusal}
	}
	// Arming replaces the module's password, so it would cut off a request of this device that is still waiting for
	// its viewer. That request goes first; it is over within session_ttl_seconds plus a minute.
	var waiting bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from remote_sessions where device_id = $1 and id <> $2::text::uuid
			and status in ('arming', 'armed', 'launched'))`, deviceID, id).Scan(&waiting); err != nil {
		return err
	}
	if waiting {
		return remoteConflict("remote_busy", "Another remote control request for this device is waiting for its connection. Try again once it has connected or ended.")
	}

	// The session's own password when it is kept: arming replaces the device's password, and the remote control
	// viewer reconnects with the session's (remote_reconnect.go).
	var sealed []byte
	_ = m.a.DB.QueryRow(ctx, `select password_enc from remote_sessions where id = $1::text::uuid`, id).Scan(&sealed)
	var password string
	if len(sealed) > 0 {
		password, err = m.a.Vault.Open(sealed)
	}
	if password == "" || err != nil {
		if password, err = newRemotePassword(); err != nil {
			return err
		}
	}
	ttl := ri.Settings.SessionTTLSeconds
	wait := m.transfers.start(deviceID, id)
	if wait == nil {
		return remoteConflict("remote_busy", "File transfer for this device is being prepared already. Try again in a moment.")
	}
	answer := m.awaitTransferArm(ctx, wait, deviceID, map[string]any{"type": "remote", "action": "arm", "session_id": id,
		"mode": mode, "ttl_seconds": ttl, "password": password})
	bg := context.WithoutCancel(ctx)

	fail := func(reason string) error {
		// The device may have armed after all (a late answer, or one this request cannot use).
		m.hub.sendTo(deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": id})
		m.a.LogActivity(bg, app.Activity{ClientID: clientID, DeviceID: deviceID, UserID: u.ID, Kind: "remote.failed", Severity: "warning",
			Message: "File transfer could not be opened. " + reason, Data: map[string]any{"session_id": id, "file_transfer": true}})
		return remoteConflict("transfer_failed", "File transfer could not be opened. "+reason)
	}
	switch {
	case answer.offline:
		return remoteConflict("device_offline", "The device is offline.")
	case !answer.armed:
		return fail(answer.reason)
	case answer.moduleID != moduleID:
		// The link would send the viewer to whatever device has the new ID; the session was set up for this one.
		slog.Warn("remote access: a file transfer arm answer named another remote ID than the session's", "device", deviceID, "session", id)
		return fail("The device answered with another remote ID than this session's. Start a new session.")
	}
	// The session may have ended while the device was being prepared.
	var still string
	if err := m.a.DB.QueryRow(bg, `select status from remote_sessions where id = $1::text::uuid`, id).Scan(&still); err != nil {
		m.hub.sendTo(deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": id})
		return err
	}
	if still != "connected" {
		m.hub.sendTo(deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": id})
		return remoteConflict("session_over", "This session ended while the device was being prepared. Start a new one.")
	}

	// The same permissions a launch gets from the policy as it is now; file transfer is on, as checked above.
	token := signRemoteToken(key, id, moduleID, time.Now().Add(remoteMaxConnected), remoteSessionPerm(&rp), u.Name)
	link := transferURL(moduleID, ri.Rendezvous, ri.Key, password, token, name)

	// That arm lasts session_ttl_seconds; the connected session's own lasts an hour (remote_reconnect.go).
	m.keepArmed(bg, id)

	what := map[string]string{"unattended": "unattended", "prompt": "the signed-in user is asked to accept"}[mode]
	m.a.Audit(r, "remote_transfer", "remote_session", id, clientID, fmt.Sprintf("File transfer with %s opened in the viewer (%s)", name, what))
	m.a.LogActivity(bg, app.Activity{ClientID: clientID, DeviceID: deviceID, UserID: u.ID, Kind: "remote.transfer",
		Message: fmt.Sprintf("File transfer opened in the viewer by %s (%s)", u.Name, what), Data: map[string]any{"session_id": id, "mode": mode}})

	viewer := ri.viewerInfo(r.URL.Query().Get("os"), r.URL.Query().Get("arch"))
	httpx.OK(w, map[string]any{"launch_url": link, "mode": mode,
		"viewer": map[string]any{"published": viewer["published"], "version": viewer["version"], "download_url": viewer["download_url"]}})
	return nil
}

// transferArmResult is how the wait for the agent's answer ended.
type transferArmResult struct {
	remoteArmAnswer
	offline bool // the arm message could not be sent
}

// awaitTransferArm sends the arm message of a registered request and waits for the agent's answer, at most
// remoteArmTimeout, or until the technician's request goes away. The request is unregistered when this returns.
func (m *module) awaitTransferArm(ctx context.Context, wait *remoteTransferWait, deviceID int64, frame map[string]any) transferArmResult {
	defer m.transfers.finish(deviceID, wait)
	if !m.hub.sendTo(deviceID, frame) {
		return transferArmResult{offline: true}
	}
	timer := time.NewTimer(remoteArmTimeout)
	defer timer.Stop()
	select {
	case a := <-wait.answer:
		return transferArmResult{remoteArmAnswer: a}
	case <-timer.C:
		return transferArmResult{remoteArmAnswer: remoteArmAnswer{reason: fmt.Sprintf("The device did not answer within %d seconds.", int(remoteArmTimeout.Seconds()))}}
	case <-ctx.Done():
		return transferArmResult{remoteArmAnswer: remoteArmAnswer{reason: "The request was canceled before the device answered."}}
	}
}

// transferAnswer hands the agent's answer to an arm message to a waiting file transfer request (onRemoteState). It
// reports whether one took it. moduleID is the ID the answer named, already reduced to digits.
func (m *module) transferAnswer(deviceID int64, sessionID, status, moduleID string, errText *string) bool {
	switch status {
	case "armed":
		return m.transfers.answer(deviceID, sessionID, remoteArmAnswer{armed: moduleID != "", moduleID: moduleID,
			reason: "The device did not report its remote ID."})
	case "failed":
		reason := "The device could not open ITKJ Remote for file transfer."
		if errText != nil && strings.TrimSpace(*errText) != "" {
			reason = sentence(clipText(*errText, 500))
		}
		return m.transfers.answer(deviceID, sessionID, remoteArmAnswer{reason: reason})
	}
	return false
}
