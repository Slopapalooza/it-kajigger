package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
	"kajigger/internal/tlscert"
)

// The endpoints under /remote/v1. The rendezvous server fetches the token key; the module posts the
// reports a RustDesk host sends to its API server (heartbeat, sysinfo, audit/conn, audit/file), and the chat
// of each session (audit/chat, an ITKJ Remote addition), to its device's own report address, whose
// credential is checked first (remote_reports_auth.go). Reports are hints for the audit trail and nothing
// else: they can move a session that a technician already started to "connected" or "ended", and add to
// its chat, and that is all. What each connection report does to a session is decided in
// remoteConnEffect.
//
// The module treats a 4xx answer to an audit report as final and retries after a 5xx, so a report that is
// not understood or matches nothing is still answered with 200. And it counts a report as stored only when
// that answer has an empty body (remoteReportStored).

const (
	// remoteReportLimit caps a report body.
	remoteReportLimit = 64 << 10
	// remoteDisconnectSeconds is how long heartbeats keep asking the module to close the connections of a
	// session the server ended.
	remoteDisconnectSeconds = 60
	// remoteMaxConns bounds the connection numbers remembered for one session. A connection that would be one more
	// is closed (remoteOpened): a viewer needs a handful at most.
	remoteMaxConns = 32
	// remoteUnknownConnGrace is how long a connection the module lists may belong to no live session before the
	// heartbeat answer names it to close. Its opening report may still be on its way: the module sends that report
	// as the connection arrives, and retries one that failed or was refused after 10 and then 30 seconds.
	remoteUnknownConnGrace = 60 * time.Second
	// remoteUnknownConnsMax bounds the connections of one module that are timed that way.
	remoteUnknownConnsMax = 256
	// remoteLostGraceSeconds is how long a session has to have been connected before a heartbeat that does
	// not list its connection can end it. A heartbeat is put together before it is sent, so one that left
	// just before the connection was accepted must not end the session it belongs to.
	remoteLostGraceSeconds = 20
	// remoteLostText is recorded on a session whose connection the module no longer has.
	remoteLostText = "The device no longer has this connection (its user signed out or switched users, ITKJ Remote restarted, or the connection dropped)."
)

// GET /remote/v1/token-key. Over plain http, while the server address is https, the answer also names that address
// (server_url, https_ports): the rendezvous server moves there on its own (tlscert.AddressHint).
func (m *module) remoteTokenKeyEndpoint(w http.ResponseWriter, r *http.Request) error {
	pub, err := m.remoteTokenPublicKey(r.Context())
	if err != nil {
		return err
	}
	out := map[string]any{"public_key": pub, "algorithm": "ed25519"}
	if !httpx.RequestIsHTTPS(r) {
		for k, v := range tlscert.AddressHint(m.a) {
			out[k] = v
		}
	}
	httpx.OK(w, out)
	return nil
}

// POST /remote/v1/api/sysinfo: acknowledged and otherwise ignored. The module stops resending its system
// information once it is answered with the text SYSINFO_UPDATED.
func remoteSysinfo(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, http.MaxBytesReader(w, r.Body, remoteReportLimit))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte("SYSINFO_UPDATED"))
}

// remoteReportStored answers an audit report (audit/conn, audit/file): 200 with an empty body. The body
// matters. The module takes anything else in a 2xx answer, "{}" included, for a failed write and sends the
// report again after 10 and then 30 seconds. It posts its reports one after another, so those 40 seconds
// held back the sign-in report behind the opening one, and a session showed "connected" that much late.
func remoteReportStored(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
}

// readRemoteReport reads a report body, at most remoteReportLimit bytes.
func readRemoteReport(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, remoteReportLimit))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return nil, &httpx.Error{Status: http.StatusRequestEntityTooLarge, Message: "The report is too large (64 KiB limit)."}
		}
		if httpx.BodyTimedOut(err) {
			// Not a 4xx, which the module takes as final: this one it sends again.
			return nil, &httpx.Error{Status: http.StatusServiceUnavailable, Message: "The report took too long to arrive."}
		}
		return nil, httpx.BadRequest("The report could not be read.")
	}
	return body, nil
}

// looseJSON reads report fields without insisting on their type: modules send IDs as strings or numbers.
type looseJSON map[string]json.RawMessage

func rawText(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	switch {
	case s == "" || s == "null" || strings.HasPrefix(s, "{") || strings.HasPrefix(s, "["):
		return ""
	case strings.HasPrefix(s, `"`):
		var out string
		if json.Unmarshal(raw, &out) != nil {
			return ""
		}
		return clipText(out, 500)
	}
	return clipText(s, 64) // a number or a boolean
}

func (l looseJSON) text(key string) string { return rawText(l[key]) }

// cleanIP returns s as a plain IP address ("" when it is not one). A port, if present, is dropped.
func cleanIP(s string) string {
	s = strings.TrimSpace(s)
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	ip := net.ParseIP(strings.Trim(s, "[]"))
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// remoteConnReport is a connection report from the module (POST /remote/v1/api/audit/conn).
type remoteConnReport struct {
	ModuleID string // digits only
	Event    string // "open" (a connection arrived, not signed in yet), "peer" (signed in or accepted: who it is), "close", or "" (not understood)
	ConnID   string // the module's number for the connection
	Ref      string // conn_audit_ref: our session ID, stamped by the rendezvous server ("" when absent or not a UUID)
	IP       string
	PeerID   string
	PeerName string
}

// parseRemoteConnReport reads a connection report. Everything known about the body's field names is in
// this function. A module sends up to three reports per connection, in this order: the first as soon as
// the connection arrives (before sign-in, and before the device's user answers the Accept prompt), the
// second after a successful sign-in or acceptance, and the third when the connection closes. A connection
// that is declined or fails to sign in sends the first and the third only.
//
//	{"id": "123456789", "uuid": "...", "conn_id": 3, "session_id": 0, "nonce": "...", "ip": "203.0.113.7", "action": "new", "conn_audit_ref": "<our session ID>"}
//	{"id": "123456789", "uuid": "...", "conn_id": 3, "session_id": 77, "nonce": "...", "peer": ["987654321", "TECH-PC"], "type": 0}
//	{"id": "123456789", "uuid": "...", "conn_id": 3, "session_id": 77, "nonce": "...", "action": "close"}
//
// session_id is the module's own number, not ours, and is ignored. ok is false when the body is not a JSON
// object or names no module ID.
func parseRemoteConnReport(body []byte) (rep remoteConnReport, ok bool) {
	var l looseJSON
	if json.Unmarshal(body, &l) != nil {
		return rep, false
	}
	rep.ModuleID = digitsOnly(l.text("id"))
	rep.ConnID, rep.IP = clipText(l.text("conn_id"), 32), cleanIP(l.text("ip"))
	// The rendezvous server sends the module "<session ID>|<technician name>". A current module reports the
	// session ID alone; one from before it knew about the name echoes the whole value.
	if ref, _, _ := strings.Cut(l.text("conn_audit_ref"), "|"); uuidRe.MatchString(ref) {
		rep.Ref = strings.ToLower(ref)
	}
	var pair []json.RawMessage
	var named struct {
		ID   json.RawMessage `json:"id"`
		Name json.RawMessage `json:"name"`
	}
	if raw := l["peer"]; json.Unmarshal(raw, &pair) == nil && len(pair) > 0 {
		rep.PeerID = rawText(pair[0])
		if len(pair) > 1 {
			rep.PeerName = rawText(pair[1])
		}
	} else if json.Unmarshal(raw, &named) == nil {
		rep.PeerID, rep.PeerName = rawText(named.ID), rawText(named.Name)
	}
	rep.PeerID, rep.PeerName = clipText(rep.PeerID, 64), clipText(rep.PeerName, 200)
	switch strings.ToLower(l.text("action")) {
	case "new":
		rep.Event = "open"
	case "close":
		rep.Event = "close"
	case "":
		if rep.PeerID != "" || rep.PeerName != "" {
			rep.Event = "peer"
		}
	}
	return rep, rep.ModuleID != ""
}

// remoteFileReport is a file transfer report from the module (POST /remote/v1/api/audit/file).
type remoteFileReport struct {
	ModuleID  string
	ConnID    string
	PeerID    string
	PeerName  string
	IP        string
	Direction string // "to_device", "from_device", or ""
	Path      string
	IsFile    bool
	Count     int
	Files     []remoteFile // at most 10
}

type remoteFile struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// parseRemoteFileReport reads a file transfer report:
//
//	{"id": "123456789", "uuid": "...", "peer_id": "987654321", "conn_id": 3, "type": 0, "path": "C:\\Users\\x",
//	 "is_file": false, "info": "{\"ip\":\"203.0.113.7\",\"name\":\"TECH-PC\",\"num\":2,\"files\":[[\"a.txt\",12],[\"b.txt\",34]]}"}
//
// type 0 is files sent to the device, 1 is files received from it. info is JSON inside a string (an object
// is accepted too); a broken info does not lose the rest of the report.
func parseRemoteFileReport(body []byte) (rep remoteFileReport, ok bool) {
	var l looseJSON
	if json.Unmarshal(body, &l) != nil {
		return rep, false
	}
	rep.ModuleID = digitsOnly(l.text("id"))
	rep.ConnID, rep.PeerID, rep.Path = clipText(l.text("conn_id"), 32), clipText(l.text("peer_id"), 64), clipText(l.text("path"), 500)
	rep.IsFile = l.text("is_file") == "true"
	switch l.text("type") {
	case "0":
		rep.Direction = "to_device"
	case "1":
		rep.Direction = "from_device"
	}
	rawInfo := l["info"]
	if s := l.text("info"); s != "" {
		rawInfo = json.RawMessage(s)
	}
	var info struct {
		IP    json.RawMessage     `json:"ip"`
		Name  json.RawMessage     `json:"name"`
		Num   json.RawMessage     `json:"num"`
		Files [][]json.RawMessage `json:"files"`
	}
	if json.Unmarshal(rawInfo, &info) == nil {
		rep.IP, rep.PeerName = cleanIP(rawText(info.IP)), clipText(rawText(info.Name), 200)
		_, _ = fmt.Sscanf(rawText(info.Num), "%d", &rep.Count)
		for _, f := range info.Files {
			if len(f) == 0 || len(rep.Files) == 10 {
				continue
			}
			file := remoteFile{Name: clipText(rawText(f[0]), 260)}
			if len(f) > 1 {
				_, _ = fmt.Sscanf(rawText(f[1]), "%d", &file.Size)
			}
			rep.Files = append(rep.Files, file)
		}
	}
	if rep.Count < len(rep.Files) {
		rep.Count = len(rep.Files)
	}
	return rep, rep.ModuleID != ""
}

// remoteChatReport is one chat message from the module (POST /remote/v1/api/audit/chat, client patch 0027).
type remoteChatReport struct {
	ModuleID string
	ConnID   string
	Nonce    string
	From     string // "technician" (sent from the viewer) or "user" (typed at the device)
	Name     string
	Text     string
	Time     time.Time // the module's clock; zero when missing or too far from the server's
}

const (
	// remoteChatTextLimit is how much of one message is kept, in bytes. The module sends at most 4000
	// characters.
	remoteChatTextLimit = 16 << 10
	// remoteChatMax bounds the messages kept for one session; later ones are dropped.
	remoteChatMax = 5000
)

// chatText keeps a message as typed (line breaks included) but without surrounding blanks or NUL
// characters, which PostgreSQL text cannot hold.
func chatText(s string, n int) string {
	return clipText(strings.ReplaceAll(s, "\x00", ""), n)
}

// parseRemoteChatReport reads a chat report:
//
//	{"id": "123456789", "uuid": "...", "conn_id": 3, "session_id": 77, "nonce": "...", "from": "technician",
//	 "name": "Dana Tech", "text": "Hello", "time": 1764371460123}
//
// name is the technician's name from the session token, or the signed-in Windows user for a reply. time is
// the module's clock in milliseconds; the module retries a report for up to two minutes, so a time more than
// 15 minutes old or 5 minutes ahead is not trusted. ok is false without a module ID, a known sender, or text.
func parseRemoteChatReport(body []byte, now time.Time) (rep remoteChatReport, ok bool) {
	var l looseJSON
	if json.Unmarshal(body, &l) != nil {
		return rep, false
	}
	rep.ModuleID = digitsOnly(l.text("id"))
	rep.ConnID, rep.Nonce = clipText(l.text("conn_id"), 32), clipText(l.text("nonce"), 64)
	rep.Name = chatText(l.text("name"), 200)
	switch strings.ToLower(l.text("from")) {
	case "technician":
		rep.From = "technician"
	case "user":
		rep.From = "user"
	}
	var text string
	if json.Unmarshal(l["text"], &text) == nil {
		rep.Text = chatText(text, remoteChatTextLimit)
	}
	var ms int64
	if json.Unmarshal(l["time"], &ms) == nil && ms > 0 {
		if t := time.UnixMilli(ms); now.Sub(t) < 15*time.Minute && t.Sub(now) < 5*time.Minute {
			rep.Time = t
		}
	}
	return rep, rep.ModuleID != "" && rep.From != "" && rep.Text != ""
}

// ---------------------------------------------------------------- matching reports to sessions

// reportedSession is the session a module report was matched to.
type reportedSession struct {
	id, status, deviceName string
	deviceID               int64 // 0 for a support session (remote_support.go)
	supportID              string
	clientID               *int64
	serverEnded            bool // ended by a technician, replaced by a newer request, or its reconnect window closed
}

func (s *reportedSession) client() int64 {
	if s.clientID == nil {
		return 0
	}
	return *s.clientID
}

func (s *reportedSession) active() bool {
	return s.status == "armed" || s.status == "launched" || s.status == "connected"
}

// reportSource is who sent a report: the device whose report address it came to (its credential was checked
// in withRemoteReportCredential), or the support request whose address it came to (withSupportReportCredential), and
// the module ID in its body.
type reportSource struct {
	deviceID  int64
	supportID string // a support request's ID (remote_support.go); deviceID is then 0
	moduleID  string // digits
}

// key names the source in memory (unknownConns).
func (src reportSource) key() string {
	if src.supportID != "" {
		return "support:" + src.supportID
	}
	return strconv.FormatInt(src.deviceID, 10) + ":" + src.moduleID
}

// target is the value remoteSourceMatch's target placeholder takes.
func (src reportSource) target() any {
	if src.supportID != "" {
		return src.supportID
	}
	return src.deviceID
}

// remoteModuleMatch is the condition that limits a query on remote_sessions s (joined with devices d on
// d.id = s.device_id) to the sessions a report may touch: sessions of the device whose report address it came
// to, and of those only the ones of the module that sent it (the ID the agent gave when it armed the session,
// or the one in the device's last inventory report). module and device are the placeholders holding the
// report's module ID (digits) and the device ID.
//
// The device is what makes this safe. A module ID is whatever a device's agent says it is, so a compromised
// device can claim another device's ID; matching by the ID alone would let it end, connect, or chat into the
// sessions of a device of another client.
func remoteModuleMatch(module, device string) string {
	return `(s.device_id = ` + device + `::bigint and (s.module_id = ` + module + `
		or regexp_replace(coalesce(d.remote ->> 'id', ''), '\D', '', 'g') = ` + module + `))`
}

// remoteSourceMatch is remoteModuleMatch for either kind of source. A support request's reports may touch only that
// request's sessions, and only with the ID the app registered under. target is the placeholder holding
// src.target().
func remoteSourceMatch(src reportSource, module, target string) string {
	if src.supportID != "" {
		return `(s.support_request_id = ` + target + `::text::uuid and s.module_id = ` + module + `)`
	}
	return remoteModuleMatch(module, target)
}

// reportDeviceKey carries the device a report's credential belongs to, from withRemoteReportCredential to the
// handlers; reportSupportKey carries the support request, from withSupportReportCredential.
type reportDeviceKey struct{}
type reportSupportKey struct{}

// reportFrom is the source of a report: the module ID it names and the device or support request its credential
// belongs to. ok is false without either, and the report is then not acted on.
func reportFrom(r *http.Request, moduleID string) (reportSource, bool) {
	deviceID, _ := r.Context().Value(reportDeviceKey{}).(int64)
	supportID, _ := r.Context().Value(reportSupportKey{}).(string)
	if supportID != "" {
		return reportSource{supportID: supportID, moduleID: moduleID}, moduleID != ""
	}
	return reportSource{deviceID: deviceID, moduleID: moduleID}, deviceID > 0 && moduleID != ""
}

var remoteActiveStatuses = []string{"armed", "launched", "connected"}

// findReportedSession returns the most recent session of the report's source that satisfies cond (which may
// use $3 and up for args), preferring a connected one, then one that is still open. nil when there is none.
func (m *module) findReportedSession(ctx context.Context, src reportSource, cond string, args ...any) (*reportedSession, error) {
	s := &reportedSession{}
	err := m.a.DB.QueryRow(ctx, `select s.id::text, s.status, coalesce(s.device_id, 0), coalesce(s.support_request_id::text, ''), s.client_id,
			coalesce(d.display_name, d.hostname, sr.computer_name, ''),
			s.disconnect_until is not null or coalesce(s.reconnect_until <= now(), false)
		from remote_sessions s left join devices d on d.id = s.device_id left join remote_support_requests sr on sr.id = s.support_request_id
		where `+remoteSourceMatch(src, "$1", "$2")+` and (`+cond+`)
		order by (s.status = 'connected') desc, (s.status in ('armed', 'launched')) desc, s.created_at desc limit 1`, append([]any{src.moduleID, src.target()}, args...)...).
		Scan(&s.id, &s.status, &s.deviceID, &s.supportID, &s.clientID, &s.deviceName, &s.serverEnded)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

// sessionByConn finds the session that remembered a connection number from its opening report. Connection
// numbers are small and reused after the module restarts, so only open sessions and ones that ended within
// the last hour are considered.
func (m *module) sessionByConn(ctx context.Context, src reportSource, connID string) (*reportedSession, error) {
	if connID == "" {
		return nil, nil
	}
	return m.findReportedSession(ctx, src, `$3 = any(s.conn_ids) and (s.status = any($4) or s.ended_at > now() - interval '1 hour')`,
		connID, remoteActiveStatuses)
}

// sessionWithoutConn is the last resort: the device's most recent open session that has not been tied to a
// connection number yet.
func (m *module) sessionWithoutConn(ctx context.Context, src reportSource, statuses ...string) (*reportedSession, error) {
	return m.findReportedSession(ctx, src, `s.status = any($3) and cardinality(s.conn_ids) = 0`, statuses)
}

// POST /remote/v1/api/audit/conn
func (m *module) remoteAuditConn(w http.ResponseWriter, r *http.Request) error {
	body, err := readRemoteReport(w, r)
	if err != nil {
		return err
	}
	if rep, ok := parseRemoteConnReport(body); ok {
		src, ok := reportFrom(r, rep.ModuleID)
		switch {
		case !ok:
		case rep.Event == "open":
			err = m.remoteOpened(r, src, rep)
		case rep.Event == "peer":
			err = m.remotePeer(r, src, rep)
		case rep.Event == "close":
			err = m.remoteClosed(r, src, rep)
		}
		if err != nil {
			return err
		}
	}
	remoteReportStored(w)
	return nil
}

// connEffect is what a connection report does to the session it was matched to.
type connEffect int

const (
	connIgnore    connEffect = iota
	connRemember             // opening report: remember the connection number and the peer address; the status stays
	connConnect              // peer report: the session becomes connected
	connReconnect            // peer report: a session that had closed by itself is connected again
	connName                 // peer report on a connected session: only who it is
	connKick                 // the session is over, so the connection should not exist: have the module close it
	connEnd                  // closing report: the last connection of a connected session closed
)

// remoteConnEffect is the state machine for the module's connection reports. The opening report ("open") is
// sent as soon as a connection arrives, before the viewer has signed in and, in prompt mode, while the
// device's user is still looking at the Accept prompt. The "peer" report follows a successful sign-in or
// acceptance, so that is what makes a session connected. A connection that closes without ever reaching
// "peer" (declined, wrong password, the viewer gave up: the reports do not say which) leaves the session as
// it was, so the viewer can try again while the device is armed and the usual expiry settles it otherwise.
//
// status is the session's status when the report arrived; serverEnded says an ended session was ended by
// the server (a technician, or a newer request) and not by its own closing report; connsLeft is how many
// connections the session still remembers after a closing report.
func remoteConnEffect(event, status string, serverEnded bool, connsLeft int) connEffect {
	open := status == "armed" || status == "launched" || status == "connected"
	closedByItself := status == "ended" && !serverEnded
	switch event {
	case "open":
		if open || closedByItself {
			return connRemember
		}
		return connKick
	case "peer":
		switch {
		case status == "connected":
			return connName
		case open:
			return connConnect
		case closedByItself:
			return connReconnect
		}
		return connKick
	case "close":
		if status == "connected" && connsLeft == 0 {
			return connEnd
		}
	}
	return connIgnore
}

// keptConns returns the connection numbers a session keeps when the module is known to have only those for
// which alive is true, and whether that changed anything.
func keptConns(conns []string, alive func(string) bool) (kept []string, changed bool) {
	kept = []string{}
	for _, c := range conns {
		if alive(c) {
			kept = append(kept, c)
		} else {
			changed = true
		}
	}
	return kept, changed
}

// heartbeatConns reads the connection numbers a heartbeat lists as open. The module leaves the key out when
// it has none, so a heartbeat without it means "no connection".
func heartbeatConns(l looseJSON) map[string]bool {
	alive := map[string]bool{}
	var list []json.RawMessage
	if json.Unmarshal(l["conns"], &list) == nil {
		for _, c := range list {
			if id := clipText(rawText(c), 32); id != "" {
				alive[id] = true
			}
		}
	}
	return alive
}

// dropLostConns takes connection numbers the module no longer has away from its open sessions, and ends a
// connected session that is left with none. Without this, a module that restarts (an upgrade, a crash, a
// reboot) leaves its session connected forever: it never sends the closing report. And because a restarted
// module counts its connections from the start again, the stale session would also claim the reports of
// the next session's connection.
//
// alive says whether the module still has a connection number. Sessions other than exceptID are looked at;
// connected ones only once they have been connected for graceSeconds.
func (m *module) dropLostConns(r *http.Request, src reportSource, exceptID string, graceSeconds int, alive func(string) bool) error {
	ctx := r.Context()
	type open struct {
		id, status, deviceName string
		conns                  []string
		deviceID               int64
		clientID               *int64
	}
	rows, err := m.a.DB.Query(ctx, `select s.id::text, s.status, s.conn_ids, coalesce(s.device_id, 0), s.client_id,
			coalesce(d.display_name, d.hostname, sr.computer_name, '')
		from remote_sessions s left join devices d on d.id = s.device_id left join remote_support_requests sr on sr.id = s.support_request_id
		where `+remoteSourceMatch(src, "$1", "$5")+` and s.status = any($2) and cardinality(s.conn_ids) > 0 and s.id::text <> $3
			and (s.status <> 'connected' or s.connected_at < now() - make_interval(secs => $4::int))`,
		src.moduleID, remoteActiveStatuses, exceptID, graceSeconds, src.target())
	if err != nil {
		return err
	}
	var found []open
	for rows.Next() {
		var s open
		if err := rows.Scan(&s.id, &s.status, &s.conns, &s.deviceID, &s.clientID, &s.deviceName); err != nil {
			rows.Close()
			return err
		}
		found = append(found, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, s := range found {
		kept, changed := keptConns(s.conns, alive)
		if !changed {
			continue
		}
		if s.status != "connected" || len(kept) > 0 {
			if _, err := m.a.DB.Exec(ctx, `update remote_sessions set conn_ids = $2 where id = $1::text::uuid and status = $3`, s.id, kept, s.status); err != nil {
				return err
			}
			continue
		}
		tag, err := m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now(), conn_ids = '{}', error = $2,
				reconnect_until = now() + make_interval(secs => $3::int)
			where id = $1::text::uuid and status = 'connected'`, s.id, remoteLostText, int(remoteReconnectWindow.Seconds()))
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		var client int64
		if s.clientID != nil {
			client = *s.clientID
		}
		m.a.Audit(r, "remote_disconnect", "remote_session", s.id, client, "The remote control connection to "+s.deviceName+" was lost: the device no longer reports it")
		m.a.LogActivity(ctx, app.Activity{ClientID: client, DeviceID: s.deviceID, Kind: "remote.ended", Severity: "warning",
			Message: "Remote control lost its connection (the device's user may have signed out or switched users); the viewer may reconnect for 3 minutes", Data: map[string]any{"session_id": s.id}})
	}
	return nil
}

// kickRemoteConn handles a connection that belongs to a session that is already over: the session keeps
// (or gets) a window in which the module's heartbeat is answered with its connections to close.
func (m *module) kickRemoteConn(ctx context.Context, s *reportedSession, rep remoteConnReport, what string) error {
	tag, err := m.a.DB.Exec(ctx, `update remote_sessions set disconnect_until = now() + make_interval(secs => $4::int),
			peer_name = coalesce(nullif($5, ''), peer_name), `+rememberConn+`
		where id = $1::text::uuid`, s.id, rep.ConnID, remoteMaxConns, remoteDisconnectSeconds, nonEmpty(rep.PeerName, rep.PeerID))
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: s.client(), DeviceID: s.deviceID, Kind: "remote.failed", Severity: "warning",
		Message: what, Data: map[string]any{"session_id": s.id, "peer_ip": rep.IP}})
	return nil
}

// rememberConn adds the report's connection number ($2) to the session's list, up to $3 of them.
const rememberConn = `conn_ids = case when $2 = '' or $2 = any(conn_ids) or cardinality(conn_ids) >= $3 then conn_ids else array_append(conn_ids, $2) end`

// remoteOpened handles the opening report of a connection: it is matched by conn_audit_ref (our session ID,
// stamped by the rendezvous server) and otherwise to the device's most recent launched or armed session that
// has no connection yet. The session only remembers the connection number and the peer address; it is not
// connected until the peer report (remotePeer).
func (m *module) remoteOpened(r *http.Request, src reportSource, rep remoteConnReport) error {
	ctx := r.Context()
	var s *reportedSession
	var err error
	if rep.Ref != "" {
		// The reference is the module's word too, so it may not name a session that is only arming or armed: a
		// token exists only from launch on, so a real connection can only belong to a launched session (or a
		// later state). Without this, an opening report naming an armed session, then a peer report, would mark
		// a session connected that no technician had opened.
		s, err = m.findReportedSession(ctx, src, `s.id = $3::text::uuid and s.status not in ('arming', 'armed')`, rep.Ref)
	}
	if s == nil && err == nil {
		// Only a session whose link a technician has opened can have a connection: a report only proves which
		// device sent it, so one must never move a session that is merely armed.
		s, err = m.sessionWithoutConn(ctx, src, "launched")
	}
	if err != nil || s == nil {
		return err // unknown IDs are ignored
	}
	switch remoteConnEffect("open", s.status, s.serverEnded, 0) {
	case connRemember:
		// A guest session takes one viewer at a time: a connection from another address while it has one is someone
		// else using the guest's launch link (remote_guest.go).
		// A support session the same (remote_support.go).
		var oneViewer, known, prompt bool
		var conns, ttl int
		var peerIP string
		if err := m.a.DB.QueryRow(ctx, `select guest_link_id is not null or support_request_id is not null, cardinality(conn_ids), coalesce(peer_ip, ''),
				$2 = any(conn_ids), mode = 'prompt', ttl_seconds
			from remote_sessions where id = $1::text::uuid`, s.id, rep.ConnID).Scan(&oneViewer, &conns, &peerIP, &known, &prompt, &ttl); err != nil {
			return err
		}
		if guestSecondViewer(oneViewer, conns, peerIP, rep.IP) {
			return m.kickGuestConn(ctx, s, rep)
		}
		// A session that already has remoteMaxConns connections takes no more: the next one is closed rather than left
		// out of the list, so that nothing about it is unknown when the session ends.
		if rep.ConnID != "" && !known && conns >= remoteMaxConns {
			return m.kickExtraConn(ctx, s, rep, fmt.Sprintf("A remote control connection arrived for a session that already has %d; the device is being told to close it", remoteMaxConns))
		}
		// A connection number belongs to one connection at a time. If another session of this module still
		// holds this one, the module has restarted since and that connection is gone.
		if rep.ConnID != "" {
			if err := m.dropLostConns(r, src, s.id, 0, func(c string) bool { return c != rep.ConnID }); err != nil {
				return err
			}
		}
		// A guest or support session's viewer may come back from a new address while it has no connection (a reconnect).
		_, err = m.a.DB.Exec(ctx, `update remote_sessions set peer_ip = case when (guest_link_id is not null or support_request_id is not null)
				and cardinality(conn_ids) = 0
				then coalesce(nullif($4, ''), peer_ip) else coalesce(peer_ip, nullif($4, '')) end, `+rememberConn+`
			where id = $1::text::uuid and status = $5 and (status <> 'ended' or coalesce(reconnect_until, ended_at + interval '1 hour') > now())`,
			s.id, rep.ConnID, remoteMaxConns, rep.IP, s.status)
		// The device's user is asked from now on. The device takes an answer only while it is armed, and part of that
		// time went by until the viewer was open, so its time starts again: once, with the session's first connection
		// (peer_ip is set from then on).
		if err == nil && prompt && s.status == "launched" && peerIP == "" && rep.IP != "" {
			m.armAgain(ctx, s.id, "launched", ttl)
		}
	case connKick:
		err = m.kickRemoteConn(ctx, s, rep, "A remote control connection arrived for a session that was already over; the device is being told to close it")
	}
	return err
}

// remotePeer handles the report the module sends after a successful sign-in or, in prompt mode, after the
// device's user accepted: this is when the session becomes connected. It is matched by the connection
// number from the opening report, otherwise to the device's most recent open session that has no
// connection number yet.
func (m *module) remotePeer(r *http.Request, src reportSource, rep remoteConnReport) error {
	ctx := r.Context()
	s, err := m.sessionByConn(ctx, src, rep.ConnID)
	byConn := s != nil
	if s == nil && err == nil {
		// Not "armed": see remoteOpened.
		s, err = m.sessionWithoutConn(ctx, src, "launched", "connected")
	}
	if err != nil || s == nil {
		return err
	}
	if !byConn {
		// A second viewer of a guest session, which the device is being told to close (remote_guest.go), names nobody.
		var kicked bool
		if m.a.DB.QueryRow(ctx, `select $2 = any(kick_conns) from remote_sessions where id = $1::text::uuid`, s.id, rep.ConnID).Scan(&kicked) == nil && kicked {
			return nil
		}
	}
	peerName := nonEmpty(rep.PeerName, rep.PeerID)
	effect := remoteConnEffect("peer", s.status, s.serverEnded, 0)
	switch effect {
	case connName:
		_, err = m.a.DB.Exec(ctx, `update remote_sessions set peer_name = coalesce(nullif($2, ''), peer_name) where id = $1::text::uuid`, s.id, peerName)
		return err
	case connKick:
		return m.kickRemoteConn(ctx, s, rep, "A remote control connection was accepted after its session was over; the device is being told to close it")
	case connConnect, connReconnect:
	default:
		return nil
	}
	var peerIP, guestLinkID, supportID string
	// The password stays (sealed): the device is kept armed with it while the session is connected, so a dropped
	// connection can come back (remote_reconnect.go).
	err = m.a.DB.QueryRow(ctx, `update remote_sessions set status = 'connected', connected_at = coalesce(connected_at, now()), ended_at = null,
			reconnect_until = null, error = null, peer_name = coalesce(nullif($2, ''), peer_name), `+strings.ReplaceAll(strings.ReplaceAll(rememberConn, "$2", "$4"), "$3", "$5")+`
		where id = $1::text::uuid and status = $3 and (status <> 'ended' or coalesce(reconnect_until, ended_at + interval '1 hour') > now())
		returning coalesce(peer_ip, ''), coalesce(guest_link_id::text, ''), coalesce(support_request_id::text, '')`,
		s.id, peerName, s.status, rep.ConnID, remoteMaxConns).Scan(&peerIP, &guestLinkID, &supportID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // another report got there first
	}
	if err != nil {
		return err
	}
	from := ""
	if peerIP != "" {
		from = " from " + peerIP
	}
	if peerName != "" {
		from += " (" + peerName + ")"
	}
	verb := map[bool]string{true: "reconnected", false: "connected"}[effect == connReconnect]
	m.a.Audit(r, "remote_connect", "remote_session", s.id, s.client(), "The device reported a remote control connection to "+s.deviceName+from)
	m.a.LogActivity(ctx, app.Activity{ClientID: s.client(), DeviceID: s.deviceID, Kind: "remote.connected", Severity: "success",
		Message: "Remote control " + verb + from, Data: map[string]any{"session_id": s.id, "peer_ip": peerIP, "peer_name": peerName}})
	if effect == connConnect && guestLinkID != "" {
		m.guestConnected(context.WithoutCancel(ctx), guestLinkID, s.id, peerIP)
	}
	if supportID != "" {
		// The app keeps its password for the whole request: nothing to arm again.
		m.supportConnected(context.WithoutCancel(ctx), supportID, s.id)
		return nil
	}
	m.keepArmed(ctx, s.id)
	return nil
}

// remoteClosed handles the closing report of a connection. A connected session ends when its last
// remembered connection closes. A session that never got as far as connected is left alone: the report
// does not say why the connection closed (declined, wrong password, or the viewer gave up), the viewer may
// try again while the device is armed, and the expiry pass ends the session if nothing else happens.
func (m *module) remoteClosed(r *http.Request, src reportSource, rep remoteConnReport) error {
	ctx := r.Context()
	s, err := m.sessionByConn(ctx, src, rep.ConnID)
	if s == nil && err == nil {
		s, err = m.sessionWithoutConn(ctx, src, "connected")
	}
	if err != nil || s == nil {
		return err
	}
	var left int
	if err := m.a.DB.QueryRow(ctx, `update remote_sessions set conn_ids = array_remove(conn_ids, $2) where id = $1::text::uuid
		returning cardinality(conn_ids)`, s.id, rep.ConnID).Scan(&left); err != nil {
		return err
	}
	if remoteConnEffect("close", s.status, s.serverEnded, left) != connEnd {
		return nil
	}
	// The viewer may reconnect for a while (remote_reconnect.go): the password stays until the window closes.
	tag, err := m.a.DB.Exec(ctx, `update remote_sessions set status = 'ended', ended_at = now(), reconnect_until = now() + make_interval(secs => $2::int)
		where id = $1::text::uuid and status = 'connected'`, s.id, int(remoteReconnectWindow.Seconds()))
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	m.a.Audit(r, "remote_disconnect", "remote_session", s.id, s.client(), "The device reported the remote control connection to "+s.deviceName+" closed")
	m.a.LogActivity(ctx, app.Activity{ClientID: s.client(), DeviceID: s.deviceID, Kind: "remote.ended",
		Message: "Remote control disconnected; the viewer may reconnect for 3 minutes", Data: map[string]any{"session_id": s.id}})
	return nil
}

// POST /remote/v1/api/heartbeat: sent by the module every few seconds while a connection is open, listing
// its open connections ("conns"), and every 15 seconds or more while it has none. The answer names the
// connections to close ("disconnect"):
//
//   - at once, for a minute: those of a session the server ended (disconnect_until), and those a session that
//     goes on does not take (kick_conns: a second viewer of a guest or support session, one more than
//     remoteMaxConns);
//   - after remoteUnknownConnGrace, for as long as the module lists them: every connection it lists that belongs to
//     no live session. That is what ends a session for good. It does not depend on a list being complete, or on
//     a heartbeat being answered within the first minute, and it covers a connection whose reports never matched a
//     session.
//
// A connection that belongs to a live session is never named, even when a session that ended earlier had the
// same number (the module numbers its connections from the start again when it restarts).
//
// The list is also how a lost connection is noticed: a connected session none of whose connections the
// module still has is ended (dropLostConns).
func (m *module) remoteHeartbeat(w http.ResponseWriter, r *http.Request) error {
	body, err := readRemoteReport(w, r)
	if err != nil {
		return err
	}
	out := map[string]any{}
	var l looseJSON
	if json.Unmarshal(body, &l) == nil {
		if src, ok := reportFrom(r, digitsOnly(l.text("id"))); ok {
			alive := heartbeatConns(l)
			if err := m.dropLostConns(r, src, "", remoteLostGraceSeconds, func(c string) bool { return alive[c] }); err != nil {
				return err
			}
			names, err := m.heartbeatDisconnect(r.Context(), src, alive, time.Now())
			if err != nil {
				return err
			}
			if len(names) > 0 {
				out["disconnect"] = names
			}
		}
	}
	httpx.OK(w, out)
	return nil
}

// remoteLiveConnSession is the condition on remote_sessions s for a session whose connections may stay open: not
// ended by the server, and open, or closed by itself and still inside the time a reconnect may come back in (the
// same window remoteOpened accepts a reconnect's opening report in).
const remoteLiveConnSession = `(s.disconnect_until is null and (s.status in ('armed', 'launched', 'connected')
	or (s.status = 'ended' and coalesce(s.reconnect_until, s.ended_at + interval '1 hour') > now())))`

// heartbeatDisconnect returns the connection numbers a heartbeat answer names to close (see remoteHeartbeat), in
// ascending order. alive is what the heartbeat listed.
func (m *module) heartbeatDisconnect(ctx context.Context, src reportSource, alive map[string]bool, now time.Time) ([]int, error) {
	// A kicked connection the module no longer lists is gone, so its number leaves kick_conns once the first minute
	// is over (within it, a heartbeat that was sent before the connection arrived must not take it off).
	if _, err := m.a.DB.Exec(ctx, `update remote_sessions s set kick_conns = array(select c from unnest(s.kick_conns) c where c = any($3::text[]))
		where s.id in (select s.id from remote_sessions s left join devices d on d.id = s.device_id
			where `+remoteSourceMatch(src, "$1", "$2")+` and cardinality(s.kick_conns) > 0 and not coalesce(s.kick_until > now(), false)
				and not (s.kick_conns <@ $3::text[]))`, src.moduleID, src.target(), setKeys(alive)); err != nil {
		return nil, err
	}
	rows, err := m.a.DB.Query(ctx, `select c, bool_or(live), bool_or(close_now) from (
			select unnest(s.conn_ids) as c, `+remoteLiveConnSession+` as live, coalesce(s.disconnect_until > now(), false) as close_now
			from remote_sessions s left join devices d on d.id = s.device_id
			where `+remoteSourceMatch(src, "$1", "$2")+` and cardinality(s.conn_ids) > 0 and (`+remoteLiveConnSession+` or s.disconnect_until > now())
			union all
			select unnest(s.kick_conns), false, true
			from remote_sessions s left join devices d on d.id = s.device_id
			where `+remoteSourceMatch(src, "$1", "$2")+` and cardinality(s.kick_conns) > 0 and s.kick_until > now()
		) x group by c`, src.moduleID, src.target())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	live, closeNow := map[string]bool{}, map[string]bool{}
	for rows.Next() {
		var c string
		var isLive, closeIt bool
		if err := rows.Scan(&c, &isLive, &closeIt); err != nil {
			return nil, err
		}
		live[c] = live[c] || isLive
		closeNow[c] = closeNow[c] || closeIt
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return disconnectList(alive, live, closeNow, m.reportAuth.unknown.due(src.key(), notLiveConns(alive, live), now)), nil
}

// notLiveConns are the listed connections that belong to no live session.
func notLiveConns(alive, live map[string]bool) []string {
	out := []string{}
	for c := range alive {
		if !live[c] {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// disconnectList puts a heartbeat answer's list together: the connections to close at once (closeNow) and those
// that have belonged to no live session for long enough (due), but never one of a live session. The module reads a
// list of numbers, so anything else is left out.
func disconnectList(alive, live, closeNow map[string]bool, due []string) []int {
	set := map[int]bool{}
	add := func(c string) {
		if live[c] {
			return
		}
		if n, err := strconv.Atoi(c); err == nil {
			set[n] = true
		}
	}
	for c := range closeNow {
		add(c)
	}
	for _, c := range due {
		if alive[c] {
			add(c)
		}
	}
	out := make([]int, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

func setKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

// unknownConns remembers, per module, since when each connection it lists has belonged to no live session, so that
// the heartbeat answer names it once remoteUnknownConnGrace has passed. It is kept in memory, per server process,
// like the report limits: a process that has not seen the connection before starts its own count.
type unknownConns struct {
	mu      sync.Mutex
	sources map[string]*unknownSource
	swept   time.Time
}

type unknownSource struct {
	since    map[string]time.Time
	lastSeen time.Time
}

// due records the module's connections that belong to no live session (notLive; any connection not in it is
// forgotten) and returns those that have done so for remoteUnknownConnGrace.
func (u *unknownConns) due(source string, notLive []string, now time.Time) []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.sources == nil {
		u.sources = map[string]*unknownSource{}
	}
	if now.Sub(u.swept) > 10*time.Minute {
		u.swept = now
		for k, s := range u.sources {
			if now.Sub(s.lastSeen) > 10*time.Minute {
				delete(u.sources, k)
			}
		}
	}
	if len(notLive) > remoteUnknownConnsMax {
		notLive = notLive[:remoteUnknownConnsMax]
	}
	old := u.sources[source]
	if len(notLive) == 0 {
		delete(u.sources, source)
		return nil
	}
	cur := &unknownSource{since: make(map[string]time.Time, len(notLive)), lastSeen: now}
	var out []string
	for _, c := range notLive {
		since := now
		if old != nil {
			if t, ok := old.since[c]; ok {
				since = t
			}
		}
		cur.since[c] = since
		if now.Sub(since) >= remoteUnknownConnGrace {
			out = append(out, c)
		}
	}
	u.sources[source] = cur
	return out
}

// POST /remote/v1/api/audit/file: recorded in the device's activity feed while it has a session that could
// be transferring files; anything else is ignored.
func (m *module) remoteAuditFile(w http.ResponseWriter, r *http.Request) error {
	body, err := readRemoteReport(w, r)
	if err != nil {
		return err
	}
	rep, ok := parseRemoteFileReport(body)
	src, from := reportFrom(r, rep.ModuleID)
	if ok && from {
		ctx := r.Context()
		s, err := m.sessionByConn(ctx, src, rep.ConnID)
		if s == nil && err == nil {
			s, err = m.findReportedSession(ctx, src, `s.status = any($3)`, []string{"connected", "launched"})
		}
		if err != nil {
			return err
		}
		if s != nil {
			what := "File transfer during remote control"
			switch rep.Direction {
			case "to_device":
				what = "Files sent to the device during remote control"
			case "from_device":
				what = "Files copied from the device during remote control"
			}
			if rep.Path != "" {
				what += ": " + rep.Path
			}
			if rep.Count > 0 {
				what += fmt.Sprintf(" (%d %s)", rep.Count, map[bool]string{true: "file", false: "files"}[rep.Count == 1])
			}
			m.a.LogActivity(ctx, app.Activity{ClientID: s.client(), DeviceID: s.deviceID, Kind: "remote.file", Message: what,
				Data: map[string]any{"session_id": s.id, "direction": rep.Direction, "path": rep.Path, "is_file": rep.IsFile,
					"count": rep.Count, "files": rep.Files, "peer_ip": rep.IP, "peer_name": nonEmpty(rep.PeerName, rep.PeerID)}})
		}
	}
	remoteReportStored(w)
	return nil
}

// POST /remote/v1/api/audit/chat: one chat message, kept with the session whose opening report gave the
// connection number, or else the device's connected session. A message that matches no session is dropped.
func (m *module) remoteAuditChat(w http.ResponseWriter, r *http.Request) error {
	body, err := readRemoteReport(w, r)
	if err != nil {
		return err
	}
	rep, ok := parseRemoteChatReport(body, time.Now())
	src, from := reportFrom(r, rep.ModuleID)
	if ok && from {
		ctx := r.Context()
		s, err := m.sessionByConn(ctx, src, rep.ConnID)
		if s == nil && err == nil {
			s, err = m.findReportedSession(ctx, src, `s.status = any($3)`, []string{"connected"})
		}
		if err != nil {
			return err
		}
		if s != nil {
			if err := m.storeRemoteChat(ctx, s.id, rep); err != nil {
				return err
			}
		}
	}
	remoteReportStored(w)
	return nil
}

// storeRemoteChat adds a message to a session's chat. A technician's message is named after the session's
// technician (the server's record, not the module's word); a reply keeps the Windows user name the module
// sent. A retried report (same nonce) and anything past remoteChatMax are not stored.
func (m *module) storeRemoteChat(ctx context.Context, sessionID string, rep remoteChatReport) error {
	var sentAt *string
	if !rep.Time.IsZero() {
		t := rep.Time.UTC().Format(time.RFC3339Nano)
		sentAt = &t
	}
	_, err := m.a.DB.Exec(ctx, `insert into remote_session_messages (session_id, sender, sender_name, body, sent_at, nonce)
		select s.id, $2, case when $2 = 'technician'
				then coalesce((select u.name from users u where u.id = s.user_id), s.user_name, nullif($3, ''))
				else nullif($3, '') end,
			$4, coalesce($5::text::timestamptz, now()), nullif($6, '')
		from remote_sessions s
		where s.id = $1::text::uuid and (select count(*) from remote_session_messages c where c.session_id = s.id) < $7
		on conflict do nothing`, sessionID, rep.From, rep.Name, rep.Text, sentAt, rep.Nonce, remoteChatMax)
	return err
}
