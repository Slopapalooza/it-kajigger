package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// The session flow. A session's password, token, and launch link are never logged and never written to the
// audit log or the activity feed: the password exists only sealed in remote_sessions.password_enc, kept while the
// session may still take a connection (remote_reconnect.go), and the token and link exist only in the launch response.

const (
	// remoteArmTimeout is how long the agent has to answer an arm request.
	remoteArmTimeout = 30 * time.Second
	// remoteConnectGrace is added to a session's time limit before it is marked expired, so a connection
	// that was being set up when the device disarmed still gets recorded.
	remoteConnectGrace = 60 * time.Second
	// remoteMaxConnected ends a connected session whose close report never arrived.
	remoteMaxConnected = 12 * time.Hour
	// remoteNoAnswerSeconds is how long a launched session may go without any connection reaching the device before
	// the API says so (no_answer). The device's module reports a connection as soon as one arrives, before sign-in
	// and before the Accept prompt, so after this long either the viewer never asked or the device dropped the
	// request (lab run of 2026-12-06, finding 5: the viewer then shows only "Please try later").
	remoteNoAnswerSeconds = 30

	// The error of an expired session: no connection ever arrived, or one did and never got as far as
	// signed in (in prompt mode, accepted by the device's user).
	remoteExpiredNoViewer    = "No connection reached the device in time."
	remoteExpiredNotAccepted = "A connection was started but was not accepted or did not sign in before the time limit."

	// remoteModuleIDMax is the longest module ID accepted (the agent accepts 6 to 20 digits).
	remoteModuleIDMax = 20
)

// remoteDisarmedGrace is remoteConnectGrace for a session that waits for the device's user, once the device said that
// it closed itself: nobody can accept any more, and an answer given just before is reported within seconds. A variable
// for the tests.
var remoteDisarmedGrace = 10 * time.Second

// The session as the API returns it. password_enc and module_id stay in the database. no_answer is true while a
// launched session has had no connection reach the device for remoteNoAnswerSeconds (see that constant).
// reconnecting is true while an ended session waits for its viewer to reconnect (remote_reconnect.go).
//
// A support session (remote_support.go) has no device: device_id is null, device_name is the computer name its app
// reported, and support names the person and the request.
var remoteSessionSelect = `select s.id::text as id, s.device_id, coalesce(d.display_name, d.hostname, sr.computer_name) as device_name, s.client_id,
		(select c.name from clients c where c.id = s.client_id) as client_name, s.user_id,
		coalesce((select u.name from users u where u.id = s.user_id), s.user_name) as user_name,
		s.mode, s.reason, s.status, s.error, s.created_at, s.armed_at, s.launched_at, s.connected_at, s.ended_at, s.peer_ip, s.peer_name,
		(select count(*) from remote_session_messages cm where cm.session_id = s.id) as chat_count,
		(s.status = 'launched' and s.peer_ip is null and cardinality(s.conn_ids) = 0
			and s.launched_at < now() - interval '` + strconv.Itoa(remoteNoAnswerSeconds) + ` seconds') as no_answer,
		coalesce(s.status = 'ended' and s.reconnect_until > now() and s.password_enc is not null, false) as reconnecting,
		s.guest_link_id::text as guest_link_id, s.ends_at,
		(select row_to_json(g) from (select l.guest_name as name, l.guest_org as org, l.created_by_name as invited_by
			from remote_guest_links l where l.id = s.guest_link_id) g) as guest,
		s.support_request_id::text as support_request_id,
		case when sr.id is null then null else json_build_object('person_name', sr.person_name, 'computer_name', sr.computer_name,
			'os', sr.os, 'entered_ip', sr.entered_ip, 'code_by', sr.created_by_name, 'state', sr.state, 'ticket_id', sr.ticket_id) end as support
	from remote_sessions s left join devices d on d.id = s.device_id left join remote_support_requests sr on sr.id = s.support_request_id`

// remoteSessionClient is the client a session belongs to for access checks: its device's, or a support session's
// own (it has no device).
const remoteSessionClient = `(case when s.device_id is null then s.client_id else d.client_id end)`

func remoteConflict(code, msg string) *httpx.Error {
	return &httpx.Error{Status: http.StatusConflict, Code: code, Message: msg}
}

func clipText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

func (m *module) remoteSession(ctx context.Context, id string) (map[string]any, error) {
	return m.a.QueryMap(ctx, remoteSessionSelect+` where s.id = $1::text::uuid`, id)
}

// drainBody reads a small request body that the handler has no use for (clients send "{}" with a POST).
// Answering without reading it can make the client see a connection reset instead of the response.
func drainBody(r *http.Request) {
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 64<<10))
}

// sessionID reads the {id} URL parameter of a session route and checks that the technician may work with the
// session's client. The access middleware checks that too; the check here keeps each handler safe on its own,
// whatever spelling of the ID reached it.
func (m *module) sessionID(r *http.Request) (string, error) {
	id := chi.URLParam(r, "id")
	if !uuidRe.MatchString(id) {
		return "", httpx.NotFound("remote session")
	}
	id = strings.ToLower(id)
	var clientID *int64
	var support bool
	err := m.a.DB.QueryRow(r.Context(), `select `+remoteSessionClient+`, s.support_request_id is not null
		from remote_sessions s left join devices d on d.id = s.device_id
		where s.id = $1::text::uuid`, id).Scan(&clientID, &support)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", httpx.NotFound("remote session")
	}
	if err != nil {
		return "", err
	}
	if err := access.Allowed(r, clientID, false); err != nil {
		return "", err
	}
	// A support session (remote_support.go) shows the person, their computer, the address they entered the code from,
	// and the chat, and ending it ends the person's request: the same permission as the support routes.
	if support && !canRemoteSupport(r) {
		return "", httpx.Forbidden("Remote support sessions need the remote support permission.")
	}
	return id, nil
}

// canRemoteSupport says whether the caller may see and act on remote support requests and their sessions.
func canRemoteSupport(r *http.Request) bool {
	u := auth.From(r.Context())
	return u != nil && u.Can("remote.support")
}

// POST /rmm/devices/{id}/remote {mode?, reason?}: ask the device to arm for one session.
func (m *module) createRemoteSession(w http.ResponseWriter, r *http.Request) error {
	deviceID, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Mode   string `json:"mode"`
		Reason string `json:"reason"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	in.Reason = clipText(in.Reason, 500)
	if in.Mode != "" && in.Mode != "unattended" && in.Mode != "prompt" {
		return httpx.BadRequest("The mode must be unattended or prompt.")
	}
	ctx := r.Context()
	u := auth.From(ctx)

	var (
		clientID            int64
		name, approval      string
		rawReport, rawUsers []byte
	)
	err = m.a.DB.QueryRow(ctx, `select client_id, coalesce(display_name, hostname), approval, remote,
			coalesce(metrics -> 'logged_in_users', '[]'::jsonb) from devices where id = $1`, deviceID).
		Scan(&clientID, &name, &approval, &rawReport, &rawUsers)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("device")
	}
	if err != nil {
		return err
	}
	if approval != "approved" {
		return remoteConflict("device_not_approved", "The device has not been approved.")
	}
	if !m.hub.online(deviceID) {
		return remoteConflict("device_offline", "The device is offline.")
	}
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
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
	var report *remoteReport
	_ = json.Unmarshal(rawReport, &report)
	if !report.running() {
		msg := "ITKJ Remote is not installed and running on this device yet."
		if report != nil && report.Error != nil && *report.Error != "" {
			msg += " The device reported: " + clipText(*report.Error, 300)
		}
		return remoteConflict("remote_not_ready", msg)
	}
	// Who is signed in comes from the device's last heartbeat.
	var users []string
	_ = json.Unmarshal(rawUsers, &users)
	signedIn := false
	for _, user := range users {
		signedIn = signedIn || strings.TrimSpace(user) != ""
	}
	mode, conflict, refusal := resolveRemoteMode(rp.Access, in.Mode, signedIn)
	if refusal != "" {
		m.a.Audit(r, "remote_refused", "device", deviceID, clientID, "Remote control of "+name+" was refused: "+refusal)
		if conflict {
			return remoteConflict("mode_not_allowed", refusal)
		}
		return &httpx.Error{Status: http.StatusBadRequest, Code: "nobody_signed_in", Message: refusal}
	}

	// Both modes get a one-session password. In prompt mode the module asks for it before it shows the
	// Accept prompt (client patch 0023), so the session token, which the rendezvous server sees, is not
	// enough on its own to reach the device's user.
	password, err := newRemotePassword()
	if err != nil {
		return err
	}
	sealed, err := m.a.Vault.Seal(password)
	if err != nil {
		return err
	}
	ttl := ri.Settings.SessionTTLSeconds
	var sid string
	var replaced int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Requests for one device take turns, so two at the same moment cannot both stay open.
		if _, err := tx.Exec(ctx, `select 1 from devices where id = $1 for update`, deviceID); err != nil {
			return err
		}
		// Arming again replaces the module's password, so an earlier request that has not connected yet
		// cannot be used any more. A connection of it that is still waiting to be accepted is closed.
		tag, err := tx.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now(), password_enc = null,
			disconnect_until = now() + make_interval(secs => $2::int),
			error = 'Replaced by a newer request.' where device_id = $1 and status in ('arming', 'armed', 'launched')`, deviceID, remoteDisconnectSeconds)
		if err != nil {
			return err
		}
		replaced = tag.RowsAffected()
		// The same goes for a session that lost its connection and was waiting for the viewer to reconnect.
		if _, err := tx.Exec(ctx, `update remote_sessions set password_enc = null, reconnect_until = now()
			where device_id = $1 and status = 'ended' and reconnect_until > now()`, deviceID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, reason, password_enc, ttl_seconds)
			values($1,$2,$3,$4,$5,nullif($6,''),$7,$8) returning id::text`,
			deviceID, clientID, u.ID, u.Name, mode, in.Reason, sealed, ttl).Scan(&sid)
	})
	if err != nil {
		return err
	}
	// This arm replaces the module's password, so a file transfer request of a connected session that is still
	// waiting for the agent ends here as well (remote_transfer.go).
	m.transfers.cancel(deviceID, "A new remote control request for this device was started and replaced it.")
	if replaced > 0 {
		m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: deviceID, UserID: u.ID, Kind: "remote.ended",
			Message: "An earlier remote control request that had not connected was replaced by a new one from " + u.Name,
			Data:    map[string]any{"replaced_by": sid}})
	}
	frame := map[string]any{"type": "remote", "action": "arm", "session_id": sid, "mode": mode, "ttl_seconds": ttl,
		"password": password}
	if !m.hub.sendTo(deviceID, frame) {
		m.failRemoteSession(ctx, sid, deviceID, "The device went offline before it could be asked.", "arming")
		return remoteConflict("device_offline", "The device is offline.")
	}
	// Fail the request on time even if nobody polls it and the background workers are off.
	time.AfterFunc(remoteArmTimeout+time.Second, func() {
		bg, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		m.sweepRemoteSessions(bg)
	})

	what := map[string]string{"unattended": "unattended", "prompt": "the signed-in user is asked to accept"}[mode]
	summary := fmt.Sprintf("Remote control of %s requested (%s)", name, what)
	if in.Reason != "" {
		summary += ": " + in.Reason
	}
	m.a.Audit(r, "remote_request", "remote_session", sid, clientID, summary)
	msg := fmt.Sprintf("Remote control requested by %s (%s)", u.Name, what)
	if in.Reason != "" {
		msg += ": " + in.Reason
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: deviceID, UserID: u.ID, Kind: "remote.requested", Message: msg,
		Data: map[string]any{"session_id": sid, "mode": mode}})

	row, err := m.remoteSession(ctx, sid)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

// GET /rmm/remote/sessions/{id}
func (m *module) getRemoteSession(w http.ResponseWriter, r *http.Request) error {
	id, err := m.sessionID(r)
	if err != nil {
		return err
	}
	m.sweepRemoteSessions(context.WithoutCancel(r.Context())) // a caller that goes away must not cut the pass short
	row, err := m.remoteSession(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("remote session")
	}
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// GET /rmm/remote/sessions/{id}/chat: the session's chat as the device reported it, oldest first. sender is
// "technician" or "user" (the person at the device); sent_at is when the device saw the message.
func (m *module) getRemoteSessionChat(w http.ResponseWriter, r *http.Request) error {
	id, err := m.sessionID(r)
	if err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `select m.id, m.sender, m.sender_name, m.body, m.sent_at, m.received_at
		from remote_session_messages m where m.session_id = $1::text::uuid order by m.sent_at, m.id`, id)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// GET /rmm/remote/sessions?device_id=&client_id=&user_id=&status=&q=&limit=&offset= (newest first).
// status takes one status or a comma list; q matches the device, the technician, the reason, and the peer.
func (m *module) listRemoteSessions(w http.ResponseWriter, r *http.Request) error {
	m.sweepRemoteSessions(context.WithoutCancel(r.Context())) // a caller that goes away must not cut the pass short
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	for param, col := range map[string]string{"device_id": "s.device_id", "client_id": "s.client_id", "user_id": "s.user_id"} {
		if v, ok := httpx.QInt64(r, param); ok {
			add(col+" = ?", v)
		}
	}
	if v := r.URL.Query().Get("status"); v != "" {
		add("s.status = any(string_to_array(?, ','))", v)
	}
	switch r.URL.Query().Get("guest") {
	case "true":
		where = append(where, "s.guest_link_id is not null")
	case "false":
		where = append(where, "s.guest_link_id is null")
	}
	switch r.URL.Query().Get("support") {
	case "true":
		where = append(where, "s.support_request_id is not null")
	case "false":
		where = append(where, "s.support_request_id is null")
	}
	if !canRemoteSupport(r) {
		where = append(where, "s.support_request_id is null") // see sessionID
	}
	if v := strings.TrimSpace(r.URL.Query().Get("q")); v != "" {
		add(`(coalesce(d.display_name, d.hostname, sr.computer_name) ilike '%' || ? || '%' or d.hostname ilike '%' || ? || '%'
			or coalesce((select u.name from users u where u.id = s.user_id), s.user_name) ilike '%' || ? || '%'
			or s.reason ilike '%' || ? || '%' or s.peer_name ilike '%' || ? || '%' or s.peer_ip ilike '%' || ? || '%'
			or sr.person_name ilike '%' || ? || '%')`, v)
	}
	where = append(where, access.FilterArgs(r, remoteSessionClient, &args, false))
	cond := strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*) from remote_sessions s left join devices d on d.id = s.device_id
		left join remote_support_requests sr on sr.id = s.support_request_id where `+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), remoteSessionSelect+" where "+cond+" order by s.created_at desc, s.id limit "+
		strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// POST /rmm/remote/sessions/{id}/launch: hand out the launch link. Only the technician who started the
// session, only while it is armed, and only once: the stored password is cleared in the same transaction.
func (m *module) launchRemoteSession(w http.ResponseWriter, r *http.Request) error {
	drainBody(r)
	id, err := m.sessionID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if reqID := m.sessionSupportRequest(ctx, id); reqID != "" {
		return m.launchSupport(w, r, reqID, id)
	}
	u := auth.From(ctx)
	m.sweepRemoteSessions(ctx)
	key, err := m.remoteTokenKey(ctx)
	if err != nil {
		return err
	}
	ri, err := m.remoteInstance(ctx)
	if err != nil {
		return err
	}
	// What the session may use comes from the device's policy as it is now, at launch.
	perm := func(deviceID int64) *remoteTokenPerm {
		ep, err := m.resolvePolicy(ctx, deviceID)
		if err != nil {
			slog.Warn("remote session permissions: read policy", "device", deviceID, "err", err)
			return remoteSessionPerm(nil)
		}
		rp := ep.Cfg.remote()
		return remoteSessionPerm(&rp)
	}
	var (
		link, deviceName   string
		deviceID, clientID int64
	)
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var (
			userID       *int64
			client       *int64
			status, mode string
			moduleID     *string
			sealed       []byte
			ttl          int
			device       string
		)
		err := tx.QueryRow(ctx, `select s.user_id, s.status, s.mode, s.module_id, s.password_enc, s.ttl_seconds, s.device_id, s.client_id,
				coalesce(d.display_name, d.hostname)
			from remote_sessions s join devices d on d.id = s.device_id where s.id = $1::text::uuid for update of s`, id).
			Scan(&userID, &status, &mode, &moduleID, &sealed, &ttl, &deviceID, &client, &device)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("remote session")
		}
		if err != nil {
			return err
		}
		if userID == nil || *userID != u.ID {
			return httpx.Forbidden("Only the technician who started this session can open it.")
		}
		switch status {
		case "armed":
		case "arming":
			return remoteConflict("not_armed", "The device has not confirmed that it is ready yet.")
		case "launched", "connected":
			return remoteConflict("already_launched", "This session has already been opened. Start a new one.")
		default:
			return remoteConflict("session_over", "This session is no longer active. Start a new one.")
		}
		// Unattended sessions always have a password; prompt sessions have one since the device checks it
		// before it asks the user (client patch 0023). A prompt session created before that has none.
		password := ""
		switch {
		case len(sealed) > 0:
			if password, err = m.a.Vault.Open(sealed); err != nil {
				return err
			}
		case mode == "unattended":
			return remoteConflict("session_over", "This session is no longer active. Start a new one.")
		}
		if moduleID == nil || digitsOnly(*moduleID) == "" {
			return remoteConflict("session_over", "The device did not report its remote ID. Start a new session.")
		}
		if client != nil {
			clientID = *client
		}
		deviceName = device
		// The token lasts as long as a session may, so the viewer can reconnect with it (remote_reconnect.go); the
		// device takes it only while it is armed with this session's password, which is kept, sealed, until then.
		token := signRemoteToken(key, id, *moduleID, time.Now().Add(remoteMaxConnected), perm(deviceID), u.Name)
		link = launchURL(*moduleID, ri.Rendezvous, ri.Key, password, token, device)
		_, err = tx.Exec(ctx, `update remote_sessions set status = 'launched', launched_at = now() where id = $1::text::uuid`, id)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "remote_launch", "remote_session", id, clientID, "Remote control of "+deviceName+" opened in the viewer")
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: deviceID, UserID: u.ID, Kind: "remote.launched",
		Message: "Remote control opened in the viewer by " + u.Name, Data: map[string]any{"session_id": id}})

	viewer := ri.viewerInfo(r.URL.Query().Get("os"), r.URL.Query().Get("arch"))
	httpx.OK(w, map[string]any{"launch_url": link,
		"viewer": map[string]any{"published": viewer["published"], "version": viewer["version"], "download_url": viewer["download_url"]}})
	return nil
}

// POST /rmm/remote/sessions/{id}/end: disarm the device and mark the session ended. Disarming only stops
// new connections (agent protocol 9.3), so for a minute the module's heartbeat is also answered with the
// session's connections to close (remoteHeartbeat). That is what ends a session that is connected, and
// what closes a connection that is still waiting at the Accept prompt or signing in.
func (m *module) endRemoteSession(w http.ResponseWriter, r *http.Request) error {
	drainBody(r)
	id, err := m.sessionID(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if reqID := m.sessionSupportRequest(ctx, id); reqID != "" {
		// Ending a support session ends its request: the person's app is told, and the code is spent.
		return m.endSupportFromSession(w, r, reqID, id)
	}
	u := auth.From(ctx)
	var deviceID int64
	var clientID *int64
	var deviceName string
	// Also a session that lost its connection and is waiting for the viewer to reconnect (remote_reconnect.go).
	err = m.a.DB.QueryRow(ctx, `update remote_sessions s set status = 'ended', ended_at = case when s.status = 'ended' then s.ended_at else now() end,
			password_enc = null, reconnect_until = case when s.reconnect_until > now() then now() else s.reconnect_until end,
			disconnect_until = now() + make_interval(secs => $2::int)
		from devices d where d.id = s.device_id and s.id = $1::text::uuid
			and (s.status in ('arming', 'armed', 'launched', 'connected') or (s.status = 'ended' and s.reconnect_until > now() and s.password_enc is not null))
		returning s.device_id, s.client_id, coalesce(d.display_name, d.hostname)`, id, remoteDisconnectSeconds).Scan(&deviceID, &clientID, &deviceName)
	if errors.Is(err, pgx.ErrNoRows) {
		// Already over, or it never existed (then the read below is a 404). A session can be marked ended
		// by a report from the device, and those reports carry no credential, so "End" still makes sure:
		// the device is told to close up once more.
		var again int64
		if m.a.DB.QueryRow(ctx, `update remote_sessions set disconnect_until = now() + make_interval(secs => $2::int)
			where id = $1::text::uuid and status = 'ended' and ended_at > now() - interval '1 hour' returning device_id`,
			id, remoteDisconnectSeconds).Scan(&again) == nil {
			m.hub.sendTo(again, map[string]any{"type": "remote", "action": "disarm", "session_id": id})
		}
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	default:
		m.hub.sendTo(deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": id})
		var cid int64
		if clientID != nil {
			cid = *clientID
		}
		m.a.Audit(r, "remote_end", "remote_session", id, cid, "Remote control of "+deviceName+" ended")
		m.a.LogActivity(ctx, app.Activity{ClientID: cid, DeviceID: deviceID, UserID: u.ID, Kind: "remote.ended",
			Message: "Remote control ended by " + u.Name, Data: map[string]any{"session_id": id}})
	}
	row, err := m.remoteSession(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("remote session")
	}
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- agent messages

// onRemoteState handles the agent's answer to an arm request (agent protocol 9.3).
func (m *module) onRemoteState(ctx context.Context, c *agentConn, raw []byte) error {
	var msg struct {
		SessionID string          `json:"session_id"`
		Status    string          `json:"status"`
		ID        json.RawMessage `json:"id"` // digits, as a string; a bare number is accepted too
		Error     *string         `json:"error"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return err
	}
	if !uuidRe.MatchString(msg.SessionID) {
		return nil
	}
	sid := strings.ToLower(msg.SessionID)
	switch msg.Status {
	case "armed":
		moduleID := digitsOnly(string(msg.ID))
		if moduleID == "" {
			// Fall back to the ID from the module's last inventory report.
			var reported *string
			_ = m.a.DB.QueryRow(ctx, `select remote ->> 'id' from devices where id = $1`, c.deviceID).Scan(&reported)
			moduleID = digitsOnly(deref(reported))
		}
		// A file transfer request for this connected session is waiting for the answer; it checks the ID itself.
		if m.transferAnswer(c.deviceID, sid, msg.Status, moduleID, nil) {
			return nil
		}
		refuse := func(reason string) error {
			m.failRemoteSession(ctx, sid, c.deviceID, reason, "arming")
			m.hub.sendTo(c.deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": sid})
			return nil
		}
		if moduleID == "" {
			return refuse("The device did not report its remote ID.")
		}
		if len(moduleID) > remoteModuleIDMax {
			return refuse("The device reported a remote ID that is not valid.")
		}
		// The ID is the agent's word, and the launch link sends the technician's viewer to whatever device has
		// it. An ID that is not the one this device last reported, but is another device's, is refused: a device
		// whose ID changed gets a new one that no other device has. When this device and others report the same
		// ID (a cloned machine), the viewer may reach either, so that is put in the device's activity feed.
		var own string
		var others int
		var newKey bool // the device got a new key and has not reported its remote ID with it yet
		if err := m.a.DB.QueryRow(ctx, `select regexp_replace(coalesce(remote ->> 'id', ''), '\D', '', 'g'),
				key_changed_at is not null and (remote_reported_at is null or remote_reported_at <= key_changed_at),
				(select count(*) from devices where id <> $1 and regexp_replace(coalesce(remote ->> 'id', ''), '\D', '', 'g') = $2)
			from devices where id = $1`, c.deviceID, moduleID).Scan(&own, &newKey, &others); err != nil {
			return refuse("The device's remote ID could not be checked. Try again.")
		}
		switch {
		case newKey && own != moduleID:
			// Until then only the ID known from before the key change is taken, so a session never goes to a computer
			// the server has not heard of as this device.
			slog.Warn("remote access: an arm answer named an unknown remote ID after a key change", "device", c.deviceID, "session", sid)
			return refuse("The agent was enrolled again and has not reported its remote ID yet. Try again in a few minutes.")
		case others > 0 && own != moduleID:
			slog.Warn("remote access: an arm answer named another device's remote ID", "device", c.deviceID, "session", sid)
			return refuse("The device answered with the remote ID of another device. Check the device, then start a new session.")
		case others > 0 && m.sessionArming(ctx, sid):
			m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "remote.duplicate_id", Severity: "warning",
				Message: fmt.Sprintf("Another device (%d in all) reports the same ITKJ Remote ID as this one, so a viewer may reach either. A cloned machine needs a new ID.", others),
				Data:    map[string]any{"session_id": sid}})
		}
		// A session that is no longer arming (it timed out, was ended, or was replaced) stays as it is. A connected
		// one was armed again so its viewer can reconnect (remote_reconnect.go), and one opened in the viewer so the
		// device's user has the whole time to answer (remoteOpened): its time starts again.
		_, err := m.a.DB.Exec(ctx, `update remote_sessions set
				status = case when status = 'arming' then 'armed' else status end,
				armed_at = case when status in ('arming', 'launched') then now() else armed_at end,
				module_id = case when status = 'arming' then $3 else module_id end,
				rearmed_at = case when status = 'connected' then now() else rearmed_at end
			where id = $1::text::uuid and device_id = $2
				and (status in ('arming', 'connected') or status = 'launched' and mode = 'prompt')`, sid, c.deviceID, moduleID)
		return err
	case "failed":
		if m.transferAnswer(c.deviceID, sid, msg.Status, "", msg.Error) {
			return nil
		}
		reason := "The device could not start remote control."
		if msg.Error != nil && strings.TrimSpace(*msg.Error) != "" {
			reason = clipText(*msg.Error, 500)
		}
		m.failRemoteSession(ctx, sid, c.deviceID, reason, "arming", "armed")
	case "disarmed":
		// The device closed itself again. Whether a viewer connected in time is settled by the module's connection
		// reports and the expiry pass. A session that waits for the device's user ends here: the module takes no
		// answer any more, so neither the user nor the technician is left waiting for one.
		var armedAt time.Time
		if m.a.DB.QueryRow(ctx, `select armed_at from remote_sessions where id = $1::text::uuid and device_id = $2
				and mode = 'prompt' and status in ('armed', 'launched') and armed_at is not null`, sid, c.deviceID).Scan(&armedAt) != nil {
			return nil
		}
		time.AfterFunc(remoteDisarmedGrace, func() {
			bg, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			m.expireDisarmed(bg, sid, armedAt)
		})
	}
	return nil
}

// expireDisarmed ends a session that nobody accepted before the device closed itself, unless the device was armed for
// it again since (armed_at then moved).
func (m *module) expireDisarmed(ctx context.Context, sid string, armedAt time.Time) {
	m.expireSessions(ctx, `id = $4::text::uuid and armed_at = $5`, sid, armedAt)
}

// expireSessions ends the sessions that are armed, or opened in the viewer, and that the condition picks (its
// parameters start at $4): nobody ever signed in or was accepted. peer_ip is set when a connection did arrive: it was
// then declined, failed to sign in, or was still waiting (the module's reports do not say which), and one that is still
// waiting is closed through the heartbeat answer. A support session's password belongs to its request (the app keeps
// it), so the request's is not touched here.
func (m *module) expireSessions(ctx context.Context, where string, args ...any) {
	type expired struct {
		ID       string
		DeviceID int64
	}
	rows, err := m.a.DB.Query(ctx, `update remote_sessions set status = 'expired', ended_at = now(), password_enc = null,
			error = case when peer_ip is null then $1 else $2 end,
			disconnect_until = case when cardinality(conn_ids) > 0 then now() + make_interval(secs => $3::int) else disconnect_until end
		where status in ('armed', 'launched') and `+where+` returning id::text, coalesce(device_id, 0)`,
		append([]any{remoteExpiredNoViewer, remoteExpiredNotAccepted, remoteDisconnectSeconds}, args...)...)
	if err != nil {
		slog.Warn("remote sessions: expire", "err", err)
		return
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[expired])
	if err != nil {
		slog.Warn("remote sessions: expire", "err", err)
		return
	}
	for _, s := range found {
		if s.DeviceID == 0 {
			continue // a support session: its request goes on waiting (remote_support.go)
		}
		m.a.LogActivity(ctx, app.Activity{DeviceID: s.DeviceID, Kind: "remote.ended", Severity: "warning",
			Message: "Remote control request expired without a connection being accepted.", Data: map[string]any{"session_id": s.ID, "expired": true}})
	}
}

// failRemoteSession marks a session failed if it is still in one of the given states. reason is shown to
// technicians as it is, so it is a whole sentence.
func (m *module) failRemoteSession(ctx context.Context, sid string, deviceID int64, reason string, from ...string) {
	tag, err := m.a.DB.Exec(ctx, `update remote_sessions set status = 'failed', error = $3, ended_at = now(), password_enc = null
		where id = $1::text::uuid and device_id = $2 and status = any($4)`, sid, deviceID, reason, from)
	if err != nil || tag.RowsAffected() == 0 {
		return
	}
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "remote.failed", Severity: "error",
		Message: "Remote control could not start. " + reason, Data: map[string]any{"session_id": sid}})
}

// ---------------------------------------------------------------- expiry

// sweepRemoteSessions moves sessions that have run out of time to their final state. It runs from the
// background workers and also whenever sessions are read, so it works when the workers are off. Each rule is
// one UPDATE, so two callers at once never record the same change twice.
func (m *module) sweepRemoteSessions(ctx context.Context) {
	type swept struct {
		id       string
		deviceID int64
	}
	run := func(sql string, args ...any) []swept {
		rows, err := m.a.DB.Query(ctx, sql, args...)
		if err != nil {
			return nil
		}
		defer rows.Close()
		var out []swept
		for rows.Next() {
			var s swept
			if rows.Scan(&s.id, &s.deviceID) == nil {
				out = append(out, s)
			}
		}
		return out
	}
	// The agent never answered the arm request.
	noAnswer := fmt.Sprintf("The device did not answer within %d seconds.", int(remoteArmTimeout.Seconds()))
	for _, s := range run(`update remote_sessions set status = 'failed', error = $1, ended_at = now(), password_enc = null
		where status = 'arming' and created_at < now() - make_interval(secs => $2::int) returning id::text, coalesce(device_id, 0)`,
		noAnswer, int(remoteArmTimeout.Seconds())) {
		// In case the request did reach the device and it armed after all.
		m.hub.sendTo(s.deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": s.id})
		m.a.LogActivity(ctx, app.Activity{DeviceID: s.deviceID, Kind: "remote.failed", Severity: "error",
			Message: "Remote control could not start. " + noAnswer, Data: map[string]any{"session_id": s.id}})
	}
	// Armed (or opened in the viewer) but nobody ever signed in or was accepted.
	m.expireSessions(ctx, `coalesce(armed_at, created_at) < now() - make_interval(secs => ttl_seconds + $4::int)`, int(remoteConnectGrace.Seconds()))
	// Connected, and the module never reported the connection closing.
	for _, s := range run(`update remote_sessions set status = 'ended', ended_at = now(), password_enc = null, conn_ids = '{}'
		where status = 'connected' and coalesce(connected_at, created_at) < now() - make_interval(secs => $1::int)
		returning id::text, coalesce(device_id, 0)`, int(remoteMaxConnected.Seconds())) {
		if s.deviceID == 0 {
			continue // a support session: its request's time limit ends it first (remote_support.go)
		}
		// It was kept armed while connected (remote_reconnect.go).
		m.hub.sendTo(s.deviceID, map[string]any{"type": "remote", "action": "disarm", "session_id": s.id})
		m.a.LogActivity(ctx, app.Activity{DeviceID: s.deviceID, Kind: "remote.ended",
			Message: "Remote control session closed after 12 hours without an end report", Data: map[string]any{"session_id": s.id}})
	}
	m.sweepGuestSessions(ctx)
	m.sweepReconnects(ctx)
	m.sweepSupport(ctx)
}

// ---------------------------------------------------------------- inventory

// ingestRemote stores the "remote" inventory section (agent protocol 9.2) on the device row.
func (m *module) ingestRemote(ctx context.Context, deviceID int64, data json.RawMessage) error {
	var in struct {
		Installed  bool            `json:"installed"`
		Version    string          `json:"version"`
		ID         json.RawMessage `json:"id"`
		Service    string          `json:"service"`
		Configured bool            `json:"configured"`
		Error      *string         `json:"error"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	rep := remoteReport{Installed: in.Installed, Version: clipText(in.Version, 100), ID: digitsOnly(string(in.ID)),
		Service: in.Service, Configured: in.Configured}
	if len(rep.ID) > 20 {
		rep.ID = rep.ID[:20]
	}
	if rep.Service != "running" && rep.Service != "stopped" {
		rep.Service = "missing"
	}
	if in.Error != nil && strings.TrimSpace(*in.Error) != "" {
		e := clipText(*in.Error, 1000)
		rep.Error = &e
	}
	b, _ := json.Marshal(rep)
	_, err := m.a.DB.Exec(ctx, `update devices set remote = $2::text::jsonb, remote_reported_at = now() where id = $1`, deviceID, string(b))
	return err
}
