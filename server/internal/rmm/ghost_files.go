package rmm

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Ghost Shell Files panel (agent protocol 11.4): the device's local drives as SYSTEM sees them. Browsing and the
// changes go through /call like every panel; downloads and uploads stream through the agent's connection here, a
// chunk at a time, and are never stored on the server. Each one is audited with the SHA-256 of what moved.

const (
	ghostFilesCap = "ghost_files" // agents 0.1.32 and later
	// ghostFilesTreeCap: whole folders (files.summary, recursive files.delete), copies, moves, and their jobs.
	ghostFilesTreeCap = "ghost_files_tree"
	// ghostFilesScanCap: the disk space scan (files.scan*), files.empty, and files.remove_profile.
	ghostFilesScanCap = "ghost_files_scan"
	// ghostFilesSavedCap: finished scans are saved on the device (files.scan_open), and the nightly scan.
	ghostFilesSavedCap = "ghost_files_saved"
	// ghostFilesCreateCap: files.create_folder.
	ghostFilesCreateCap = "ghost_files_create"
	fileTransferMax     = 256 << 20 // the agent's limit, both ways
	fileChunkBytes      = 192 << 10 // the most a ghost_file data frame carries
	fileWindow          = 8         // chunks in flight beyond the last acknowledgment
	fileDownloadValid   = 60 * time.Second
	fileIdle            = 60 * time.Second // no frame for this long ends a transfer
	fileStageWait       = 2 * time.Minute  // the agent flushes the staged file before it says so
	fileHashWait        = 5 * time.Minute  // files.hash and files.properties read a whole file
	fileScanWait        = 60 * time.Second // files.scan_list and files.scan_largest: a folder with 100,000 entries on a slow disk
	fileEmptyMaxHours   = 8760             // files.empty: the oldest an item may have to be, a year
	fileTransfersEach   = 8                // transfers one technician may have open at once
	fileMaxPath         = 32767
)

// fileOut is a ghost_file_out frame.
type fileOut struct {
	WorkspaceID int64   `json:"workspace_id"`
	TransferID  string  `json:"transfer_id"`
	Seq         uint64  `json:"seq"`
	Data        string  `json:"data"`
	Ack         *uint64 `json:"ack"`
	State       string  `json:"state"` // ready | staged | done | failed, or "" for data and acknowledgments
	Size        *int64  `json:"size"`
	SHA256      string  `json:"sha256"`
	Error       string  `json:"error"`
}

// fileTransfer is one download or upload between the browser and the agent.
type fileTransfer struct {
	id          string
	upload      bool
	workspaceID int64
	deviceID    int64
	userID      int64
	path, name  string
	size        int64
	expect      json.RawMessage // an upload's expectation of its target
	purpose     string          // "view" (a download for the text editor), "edit" (an upload that saves it), or "create" (a new, empty file)
	replaces    string          // for "edit": the SHA-256 of the content the edit replaces
	created     time.Time
	frames      chan fileOut
	ended       chan struct{} // closed when the workspace closes, or frames were lost
	endOnce     sync.Once
	why         atomic.Value // string: why it ended
	// Guarded by the table's lock.
	ready   bool     // the agent opened the file (download) or the staging file (upload)
	claimed bool     // the browser's GET or PUT began; a transfer is used once
	staged  *fileOut // a zero-byte upload is staged at once
}

func (t *fileTransfer) end(why string) {
	t.endOnce.Do(func() {
		t.why.Store(why)
		close(t.ended)
	})
}

func (t *fileTransfer) endedWhy() string {
	if s, ok := t.why.Load().(string); ok {
		return s
	}
	return "the transfer ended"
}

type transferTable struct {
	mu sync.Mutex
	m  map[string]*fileTransfer
}

var ghostTransfers = &transferTable{m: map[string]*fileTransfer{}}

// add registers a transfer. Ones the browser never claimed are forgotten after two minutes: by then the agent has
// let go of them too.
func (tt *transferTable) add(t *fileTransfer) error {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	mine := 0
	for id, o := range tt.m {
		if !o.claimed && time.Since(o.created) > 2*time.Minute {
			delete(tt.m, id)
			continue
		}
		if o.userID == t.userID {
			mine++
		}
	}
	if mine >= fileTransfersEach {
		return &httpx.Error{Status: http.StatusConflict, Code: "TooManyTransfers", Message: "finish or cancel one of your file transfers first"}
	}
	t.frames = make(chan fileOut, 64)
	t.ended = make(chan struct{})
	t.created = time.Now()
	tt.m[t.id] = t
	return nil
}

func (tt *transferTable) remove(id string) {
	tt.mu.Lock()
	delete(tt.m, id)
	tt.mu.Unlock()
}

// open marks a transfer ready for the browser once the agent opened its side.
func (tt *transferTable) open(t *fileTransfer, path, name string, size int64, staged *fileOut) {
	tt.mu.Lock()
	t.path, t.name, t.size, t.staged, t.ready = path, name, size, staged, true
	tt.mu.Unlock()
}

// claim hands a ready transfer to the browser request that carries it out, once.
func (tt *transferTable) claim(id string, ws *ghostWorkspace, userID int64, upload bool) (*fileTransfer, error) {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	t := tt.m[id]
	gone := &httpx.Error{Status: http.StatusGone, Code: "TransferGone", Message: "this transfer is no longer open; start it again"}
	if t == nil || t.workspaceID != ws.ID || t.userID != userID || t.upload != upload || !t.ready {
		return nil, gone
	}
	if t.claimed || (!upload && time.Since(t.created) > fileDownloadValid) {
		return nil, gone
	}
	t.claimed = true
	return t, nil
}

// endWorkspace ends the transfers of a workspace that closed.
func (tt *transferTable) endWorkspace(workspaceID int64, why string) {
	tt.mu.Lock()
	var list []*fileTransfer
	for _, t := range tt.m {
		if t.workspaceID == workspaceID {
			list = append(list, t)
		}
	}
	tt.mu.Unlock()
	for _, t := range list {
		t.end(why)
	}
}

func (tt *transferTable) get(id string) *fileTransfer {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	return tt.m[id]
}

// endFileTransfers is called wherever a workspace closes.
func endFileTransfers(workspaceID int64, why string) { ghostTransfers.endWorkspace(workspaceID, why) }

// onGhostFileOut passes a transfer's frame to the request that carries it out. It never blocks the agent's reader:
// a transfer that cannot keep up ends instead.
func (m *module) onGhostFileOut(_ context.Context, c *agentConn, raw []byte) error {
	var f fileOut
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	t := ghostTransfers.get(f.TransferID)
	if t == nil || t.deviceID != c.deviceID || t.workspaceID != f.WorkspaceID {
		return nil
	}
	select {
	case t.frames <- f:
	default:
		t.end("the server could not keep up with the device")
	}
	return nil
}

// ---------------------------------------------------------------- checks shared with /call

// checkLocalPath refuses what the agent would refuse anyway, before anything is sent: the agent stays the authority.
func checkLocalPath(p string) error {
	if strings.TrimSpace(p) == "" {
		return httpx.BadRequest("a path is needed")
	}
	if len(p) > fileMaxPath*3 {
		return httpx.BadRequest("the path is too long")
	}
	s := strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, `\??\`) {
		return &httpx.Error{Status: http.StatusBadRequest, Code: "PathRefused",
			Message: "network and device paths are not opened: the Files panel works on the device's local drives"}
	}
	if len(s) < 3 || !isDriveLetter(s[0]) || s[1] != ':' || s[2] != '\\' {
		return httpx.BadRequest(`a path starts with a drive letter, such as C:\`)
	}
	return nil
}

func isDriveLetter(b byte) bool { return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') }

// baseName is the last part of a path the agent checks in full.
func baseName(p string) string {
	s := strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`)
	if i := strings.LastIndexByte(s, '\\'); i >= 0 {
		return s[i+1:]
	}
	return s
}

// isDriveRoot reports whether a path that checkLocalPath took names nothing but a drive.
func isDriveRoot(p string) bool {
	return len(strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`)) <= 2
}

// parentOf is the folder of a path, with its trailing backslash on a drive's root.
func parentOf(p string) string {
	s := strings.TrimRight(strings.ReplaceAll(p, "/", `\`), `\`)
	i := strings.LastIndexByte(s, '\\')
	if i < 0 {
		return s
	}
	if i == 2 {
		return s[:3]
	}
	return s[:i]
}

// filesConn is the device's connection, when its agent has the Files panel.
func (m *module) filesConn(ctx context.Context, ws *ghostWorkspace) (*agentConn, error) {
	if !m.ghostSwitches(ctx).HostTools {
		return nil, &httpx.Error{Status: http.StatusConflict, Code: "PolicyDenied", Message: "an administrator has turned Ghost Shell off"}
	}
	c := m.hub.get(ws.DeviceID)
	if c == nil {
		return nil, &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	if !c.caps[ghostFilesCap] {
		return nil, &httpx.Error{Status: http.StatusConflict, Code: "AgentTooOld",
			Message: "this device's agent has no Files panel yet; it needs agent 0.1.32 or later"}
	}
	return c, nil
}

// filesCall checks a files.* operation sent through /call and says how long to wait for a read.
func (m *module) filesCall(ctx context.Context, ws *ghostWorkspace, operation string, params json.RawMessage) (time.Duration, error) {
	if operation == "files.download" || operation == "files.upload" {
		return 0, httpx.BadRequest("downloads and uploads go through the file transfer routes")
	}
	c, err := m.filesConn(ctx, ws)
	if err != nil {
		return 0, err
	}
	var p struct {
		Path    *string `json:"path"`
		NewName *string `json:"new_name"`
		To      *string `json:"to"`
		Name    *string `json:"name"`
		OpID    *string `json:"op_id"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return 0, httpx.BadRequest("parameters must be a JSON object")
		}
	}
	var recursive struct {
		Recursive bool `json:"recursive"`
	}
	_ = json.Unmarshal(params, &recursive)
	if err := filesAgentCan(c.caps, operation, recursive.Recursive); err != nil {
		return 0, err
	}
	if needsFilesScan(operation) {
		return filesScanCall(operation, params)
	}
	switch operation {
	case "files.jobs":
		return 0, nil
	case "files.cancel":
		if p.OpID == nil || !validOpID(*p.OpID) {
			return 0, httpx.BadRequest("say which change to cancel (op_id)")
		}
		return 0, nil
	case "files.copy", "files.move":
		if p.To == nil {
			return 0, httpx.BadRequest("say which folder it goes to (to)")
		}
		if err := checkLocalPath(*p.To); err != nil {
			return 0, err
		}
		if p.Name == nil || !validFileName(*p.Name) {
			return 0, httpx.BadRequest(`a name is needed, without \, /, or :`)
		}
	}
	if operation != "files.drives" {
		if p.Path == nil {
			return 0, httpx.BadRequest("a path is needed")
		}
		if err := checkLocalPath(*p.Path); err != nil {
			return 0, err
		}
	}
	if operation == "files.create_folder" && isDriveRoot(*p.Path) {
		return 0, httpx.BadRequest("the path must name the new folder")
	}
	if operation == "files.rename" {
		if p.NewName == nil || !validFileName(*p.NewName) {
			return 0, httpx.BadRequest(`a new name is needed, without \, /, or :`)
		}
	}
	if operation == "files.hash" || operation == "files.properties" || operation == "files.summary" {
		return fileHashWait, nil
	}
	return 0, nil
}

// filesAgentCan refuses an operation whose capability the device's agent did not announce.
func filesAgentCan(caps map[string]bool, operation string, recursive bool) error {
	var why string
	switch {
	case needsFilesTree(operation, recursive) && !caps[ghostFilesTreeCap]:
		why = "copying, moving, and deleting whole folders need a newer agent on this device (0.1.35 or later)"
	case needsFilesScan(operation) && !caps[ghostFilesScanCap]:
		why = "measuring disk space, emptying temporary folders, and removing user profiles need a newer agent on this device (later than 0.1.47)"
	case operation == "files.scan_open" && !caps[ghostFilesSavedCap]:
		why = "opening a saved disk space scan needs a newer agent on this device (later than 0.1.48)"
	case operation == "files.create_folder" && !caps[ghostFilesCreateCap]:
		why = "making a new folder needs a newer agent on this device (later than 0.1.49)"
	default:
		return nil
	}
	return &httpx.Error{Status: http.StatusConflict, Code: "AgentTooOld", Message: why}
}

// needsFilesTree reports whether an operation needs an agent with ghost_files_tree: older agents with the Files panel
// would refuse it, or (a recursive delete) read it as a plain delete.
func needsFilesTree(operation string, recursive bool) bool {
	switch operation {
	case "files.summary", "files.copy", "files.move", "files.jobs", "files.cancel":
		return true
	case "files.delete":
		return recursive
	}
	return false
}

// needsFilesScan reports whether an operation needs an agent with ghost_files_scan.
func needsFilesScan(operation string) bool {
	switch operation {
	case "files.scan", "files.scan_status", "files.scan_list", "files.scan_largest", "files.scan_places", "files.scan_cancel",
		"files.scan_open", "files.empty", "files.remove_profile":
		return true
	}
	return false
}

// filesScanCall checks a disk space operation and says how long to wait for a read. Which folders files.empty takes,
// how old their items must be at least, and which profiles can be removed is the agent's decision.
func filesScanCall(operation string, params json.RawMessage) (time.Duration, error) {
	var p struct {
		Path           *string         `json:"path"`
		ScanID         *string         `json:"scan_id"`
		OlderThanHours json.RawMessage `json:"older_than_hours"`
		SeenAt         *string         `json:"seen_at"`
		SID            *string         `json:"sid"`
		LastUsed       *string         `json:"last_used"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return 0, httpx.BadRequest("parameters must be a JSON object")
		}
	}
	switch operation {
	case "files.scan_list", "files.scan_largest", "files.scan_places", "files.scan_cancel":
		if p.ScanID == nil || !validOpID(*p.ScanID) {
			return 0, httpx.BadRequest("say which scan it is about (scan_id)")
		}
	}
	switch operation {
	case "files.scan", "files.scan_open", "files.empty", "files.remove_profile":
		if p.Path == nil {
			return 0, httpx.BadRequest("a path is needed")
		}
		if err := checkLocalPath(*p.Path); err != nil {
			return 0, err
		}
		if operation == "files.scan_open" {
			return fileScanWait, nil // it is read from the device's disk
		}
	case "files.scan_list", "files.scan_largest":
		// Without a path it is the scan's own folder.
		if p.Path != nil {
			if err := checkLocalPath(*p.Path); err != nil {
				return 0, err
			}
		}
		return fileScanWait, nil
	}
	if operation == "files.empty" {
		// Read as text: a number in quotes or with a fraction is not one the agent takes.
		if hours, err := strconv.Atoi(string(p.OlderThanHours)); err != nil || hours < 0 || hours > fileEmptyMaxHours {
			return 0, httpx.BadRequest(fmt.Sprintf("say how old an item must be to go, in whole hours from 0 to %d (older_than_hours)", fileEmptyMaxHours))
		}
		if p.SeenAt == nil {
			return 0, httpx.BadRequest("say when the numbers were read (seen_at)")
		}
		if _, err := time.Parse(time.RFC3339Nano, *p.SeenAt); err != nil {
			return 0, httpx.BadRequest("seen_at is the time files.scan_places gave, such as 2026-12-26T14:02:11.0412345Z")
		}
	}
	if operation == "files.remove_profile" {
		// Both are null for a folder that no account has, and the last use for a profile Windows has no time for.
		if p.SID != nil && !userSID.MatchString(*p.SID) {
			return 0, httpx.BadRequest("sid is the user's SID as the folder's profile shows it, or null")
		}
		if p.LastUsed != nil {
			if _, err := time.Parse(time.RFC3339Nano, *p.LastUsed); err != nil {
				return 0, httpx.BadRequest("last_used is the time the folder's profile shows, or null")
			}
		}
	}
	return 0, nil
}

// userSID is a SID as Windows writes it.
var userSID = regexp.MustCompile(`^S-1(-[0-9]{1,15}){1,16}$`)

// validFileName is a name the agent checks in full: not empty and without a path separator or a stream colon.
func validFileName(s string) bool {
	return strings.TrimSpace(s) != "" && !strings.ContainsAny(s, `\/:`) && len(s) <= 1024
}

// validOpID is a change's id as the server makes them. A scan's id, which the agent makes, has the same form.
func validOpID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

// describeFileChange is a files.* change's line in the record.
func describeFileChange(op string, params, expect map[string]any) string {
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	path := str(params, "path")
	switch op {
	case "files.create_folder":
		return "Create folder " + path
	case "files.rename":
		return fmt.Sprintf("Rename %s to %s", path, str(params, "new_name"))
	case "files.delete":
		if recursive, _ := params["recursive"].(bool); recursive {
			return fmt.Sprintf("Delete folder %s and everything in it (%s files, %s folders, %s links, %s bytes)", path,
				number(expect, "files"), number(expect, "folders"), number(expect, "links"), number(expect, "bytes"))
		}
		if k := str(expect, "kind"); k == "folder" || k == "link" {
			return "Delete " + k + " " + path
		}
		return "Delete " + path
	case "files.copy", "files.move":
		verb := "Copy"
		if op == "files.move" {
			verb = "Move"
		}
		dest := strings.TrimRight(str(params, "to"), `\`) + `\` + str(params, "name")
		if k := str(expect, "kind"); k == "folder" {
			return fmt.Sprintf("%s folder %s to %s", verb, path, dest)
		}
		return fmt.Sprintf("%s %s to %s", verb, path, dest)
	case "files.empty":
		what, stays := path, "changed"
		if parent := parentOf(path); len(parent) == 3 && strings.EqualFold(baseName(path), "$Recycle.Bin") {
			what, stays = "the recycle bin on "+strings.ToUpper(parent[:2])+", for every user", "was deleted"
		}
		switch hours := number(params, "older_than_hours"); hours {
		case "0":
			return "Empty " + what
		case "1":
			return fmt.Sprintf("Empty %s, except what %s in the last hour", what, stays)
		default:
			return fmt.Sprintf("Empty %s, except what %s in the last %s hours", what, stays, hours)
		}
	case "files.remove_profile":
		if sid := str(params, "sid"); sid != "" {
			return fmt.Sprintf("Remove the user profile %s (%s) and everything in it", path, sid)
		}
		return fmt.Sprintf("Remove the leftover profile folder %s and everything in it", path)
	case "files.upload":
		size := "?"
		if f, ok := params["size"].(float64); ok {
			size = strconv.FormatInt(int64(f), 10)
		}
		return fmt.Sprintf("Upload %s to %s (%s bytes, SHA-256 %s)", baseName(path), parentOf(path), size, str(params, "sha256"))
	}
	return op
}

// emptyLeftText says how many items files.empty could not delete, or "" when there were none. They do not make the
// change fail, so "done" alone would hide them. Items kept for their age are in the change's own line already.
func emptyLeftText(result json.RawMessage) string {
	var r struct {
		Failed int64 `json:"failed_count"`
		Left   int64 `json:"left_count"`
	}
	if json.Unmarshal(result, &r) != nil || r.Failed+r.Left <= 0 {
		return ""
	}
	return fmt.Sprintf(". Left because they are in use or protected: %d", r.Failed+r.Left)
}

// number is a count from a change's parameters or expectation, as text ("?" when it is missing).
func number(m map[string]any, k string) string {
	if f, ok := m[k].(float64); ok {
		return strconv.FormatInt(int64(f), 10)
	}
	return "?"
}

// ---------------------------------------------------------------- talking to the agent

func fileFrame(ws *ghostWorkspace, transferID, action string, seq uint64) map[string]any {
	return map[string]any{"type": "ghost_file", "workspace_id": ws.ID, "generation": ws.Generation,
		"transfer_id": transferID, "action": action, "seq": seq}
}

// ghostRead sends a read operation and waits for the device's answer.
func (m *module) ghostRead(ctx context.Context, ws *ghostWorkspace, c *agentConn, op string, params any) (ghostResultFrame, error) {
	raw, err := json.Marshal(params)
	if err != nil {
		return ghostResultFrame{}, err
	}
	requestID, err := randomID("r-")
	if err != nil {
		return ghostResultFrame{}, err
	}
	answer := m.ghost.waitCall(requestID, ws.DeviceID)
	defer m.ghost.forgetCall(requestID)
	if !m.pushCall(c, ws, requestID, op, "", raw, nil, false) {
		return ghostResultFrame{}, &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	timeout := time.NewTimer(ghostReadWait)
	defer timeout.Stop()
	select {
	case res := <-answer:
		return res, nil
	case <-c.done:
		return ghostResultFrame{Status: "failed", Error: "the device went offline before it answered"}, nil
	case <-timeout.C:
		return ghostResultFrame{}, &httpx.Error{Status: http.StatusGatewayTimeout, Code: "ghost_timeout", Message: "the device did not answer in time"}
	case <-ctx.Done():
		return ghostResultFrame{}, ctx.Err()
	}
}

// next waits for a transfer's next frame.
func (t *fileTransfer) next(ctx context.Context, c *agentConn, wait time.Duration) (fileOut, error) {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case f := <-t.frames:
		if f.State == "failed" {
			why := f.Error
			if why == "" {
				why = "the device stopped the transfer"
			}
			return f, errors.New(why)
		}
		return f, nil
	case <-t.ended:
		return fileOut{}, errors.New(t.endedWhy())
	case <-c.done:
		return fileOut{}, errors.New("the device went offline")
	case <-timer.C:
		return fileOut{}, errors.New("the device stopped answering")
	case <-ctx.Done():
		return fileOut{}, errBrowserLeft
	}
}

var errBrowserLeft = errors.New("canceled in the browser")

func transferFailed(why string) error {
	return &httpx.Error{Status: http.StatusConflict, Code: "TransferFailed", Message: why}
}

func (m *module) auditTransfer(r *http.Request, ws *ghostWorkspace, kind string, text string, ok bool, data map[string]any) {
	text += " through Ghost Shell" + forTicket(ws.ticketLabel())
	m.a.Audit(r, "ghost_"+kind, "device", ws.DeviceID, ws.ClientID, text)
	severity := "info"
	if !ok {
		severity = "warning"
	}
	u := auth.From(r.Context())
	var uid int64
	if u != nil {
		uid = u.ID
		text = text + " (" + u.Name + ")"
	}
	m.a.LogActivity(context.Background(), app.Activity{DeviceID: ws.DeviceID, UserID: uid, Kind: "ghost." + kind, Severity: severity,
		Message: "Ghost Shell: " + text, Data: data})
}

// ---------------------------------------------------------------- downloads

// POST /rmm/ghost/{wid}/files/downloads {path}: the agent opens the file and holds it for a minute. The answer
// names the one-time link the browser then opens.
func (m *module) startFileDownload(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Path    string `json:"path"`
		Purpose string `json:"purpose"` // "view": for the text editor (audited as opened, not downloaded)
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Purpose != "" && in.Purpose != "view" && in.Purpose != "download" {
		return httpx.BadRequest(`purpose is "download" or "view"`)
	}
	ws, u, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	if err := ghostPanelAllowed(ws, "files.download"); err != nil {
		return err
	}
	if err := checkLocalPath(in.Path); err != nil {
		return err
	}
	ctx := r.Context()
	c, err := m.filesConn(ctx, ws)
	if err != nil {
		return err
	}
	tid, err := randomID("tr-")
	if err != nil {
		return err
	}
	t := &fileTransfer{id: tid, workspaceID: ws.ID, deviceID: ws.DeviceID, userID: u.ID, purpose: in.Purpose}
	if err := ghostTransfers.add(t); err != nil {
		return err
	}
	res, err := m.ghostRead(ctx, ws, c, "files.download", map[string]any{"path": in.Path, "transfer_id": tid})
	if err != nil || res.Status != "ok" {
		ghostTransfers.remove(tid)
		if err != nil {
			return err
		}
		httpx.OK(w, map[string]any{"status": res.Status, "error": nullIfEmpty(res.Error), "result": rawOrNull(res.Result)})
		return nil
	}
	var info struct {
		Path     string  `json:"path"`
		Name     string  `json:"name"`
		Size     int64   `json:"size"`
		Modified *string `json:"modified"`
	}
	if json.Unmarshal(res.Result, &info) != nil || info.Size < 0 || info.Size > fileTransferMax {
		ghostTransfers.remove(tid)
		c.push(fileFrame(ws, tid, "cancel", 0))
		return transferFailed("the device's answer was not understood")
	}
	if info.Path == "" {
		info.Path = in.Path
	}
	if info.Name == "" {
		info.Name = baseName(info.Path)
	}
	ghostTransfers.open(t, info.Path, info.Name, info.Size, nil)
	httpx.OK(w, map[string]any{"status": "ok", "transfer_id": tid, "path": info.Path, "name": info.Name, "size": info.Size,
		"modified": info.Modified, "expires_in": int(fileDownloadValid.Seconds()),
		"href": fmt.Sprintf("/api/v1/rmm/ghost/%d/files/downloads/%s", ws.ID, tid)})
	return nil
}

// attachment is a Content-Disposition that saves the file under its own name.
func attachment(name string) string {
	if v := mime.FormatMediaType("attachment", map[string]string{"filename": name}); v != "" {
		return v
	}
	return "attachment"
}

// GET /rmm/ghost/{wid}/files/downloads/{tid}: streams the file the agent holds, once. Nothing reaches the browser
// until the first chunk arrives, so a refusal is an error rather than a broken file.
func (m *module) fileDownload(w http.ResponseWriter, r *http.Request) error {
	ws, u, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	if err := ghostPanelAllowed(ws, "files.download"); err != nil {
		return err
	}
	t, err := ghostTransfers.claim(chi.URLParam(r, "tid"), ws, u.ID, false)
	if err != nil {
		return err
	}
	defer ghostTransfers.remove(t.id)
	ctx := r.Context()
	c, err := m.filesConn(ctx, ws)
	if err != nil {
		return err
	}
	if !c.push(fileFrame(ws, t.id, "start", 0)) {
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	h := sha256.New()
	var got int64
	var seq uint64
	started := false
	rc := http.NewResponseController(w)
	begin := func() {
		hd := w.Header()
		hd.Set("Content-Type", "application/octet-stream")
		hd.Set("Content-Disposition", attachment(t.name))
		hd.Set("Content-Length", strconv.FormatInt(t.size, 10))
		hd.Set("Cache-Control", "no-store")
		hd.Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		started = true
	}
	data := map[string]any{"workspace_id": ws.ID, "transfer_id": t.id, "path": t.path, "size": t.size}
	fail := func(why string) error {
		c.push(fileFrame(ws, t.id, "cancel", 0))
		data["error"], data["bytes"] = why, got
		m.auditTransfer(r, ws, "download", fmt.Sprintf("Download of %s stopped after %d of %d bytes: %s", t.path, got, t.size, why), false, data)
		if !started {
			return transferFailed(why)
		}
		// Headers are out: cut the connection, so the browser marks the file failed instead of keeping a short one.
		panic(http.ErrAbortHandler)
	}
	for {
		f, err := t.next(ctx, c, fileIdle)
		if err != nil {
			return fail(err.Error())
		}
		switch {
		case f.Data != "":
			if f.Seq != seq {
				return fail("a part of the file went missing on the way")
			}
			b, err := base64.StdEncoding.DecodeString(f.Data)
			if err != nil || len(b) > fileChunkBytes || got+int64(len(b)) > t.size {
				return fail("the device sent more than the file holds")
			}
			if !started {
				begin()
			}
			_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Minute))
			if _, err := w.Write(b); err != nil {
				return fail("the browser stopped taking the file")
			}
			_ = rc.Flush()
			h.Write(b)
			got += int64(len(b))
			c.push(fileFrame(ws, t.id, "ack", seq))
			seq++
		case f.State == "done":
			sum := hex.EncodeToString(h.Sum(nil))
			if got != t.size || f.Size == nil || *f.Size != got || !strings.EqualFold(f.SHA256, sum) {
				return fail("the file arrived incomplete or changed on the way")
			}
			if !started {
				begin() // an empty file
			}
			data["sha256"] = sum
			text := fmt.Sprintf("Downloaded %s (%d bytes, SHA-256 %s)", t.path, got, sum)
			if t.purpose == "view" {
				data["purpose"] = "view"
				text = fmt.Sprintf("Opened %s in the text editor (%d bytes, SHA-256 %s)", t.path, got, sum)
			}
			m.auditTransfer(r, ws, "download", text, true, data)
			return nil
		}
	}
}

// ---------------------------------------------------------------- uploads

// POST /rmm/ghost/{wid}/files/uploads {path, size, expect}: the agent creates a staging file for the upload. expect
// says what the target must still be when the file moves into place: {"exists": false} for a new file, or the
// kind, size, modified, and sha256 the technician saw of the file it replaces.
func (m *module) startFileUpload(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Path   string          `json:"path"`
		Size   *int64          `json:"size"`
		Expect json.RawMessage `json:"expect"`
		// "edit" saves the text editor's content over the file it opened, "create" makes a new, empty file.
		Purpose string `json:"purpose"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ws, u, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	if err := ghostPanelAllowed(ws, "files.upload"); err != nil {
		return err
	}
	if err := checkLocalPath(in.Path); err != nil {
		return err
	}
	if isDriveRoot(in.Path) {
		return httpx.BadRequest("the path must name the file to write")
	}
	if in.Size == nil || *in.Size < 0 {
		return httpx.BadRequest("the upload's size is needed")
	}
	if *in.Size > fileTransferMax {
		return &httpx.Error{Status: http.StatusRequestEntityTooLarge, Code: "TooLarge",
			Message: fmt.Sprintf("uploads are limited to %d MiB", fileTransferMax>>20)}
	}
	var expect map[string]any
	if nullableJSON(in.Expect) == nil || json.Unmarshal(in.Expect, &expect) != nil || len(expect) == 0 {
		return httpx.BadRequest(`say what the target is expected to be: {"exists": false} for a new file, or the file it replaces`)
	}
	if len(in.Expect) > ghostMaxParams {
		return httpx.BadRequest("parameters are limited to 64 KiB")
	}
	var replaces string
	switch in.Purpose {
	case "", "upload":
	case "edit":
		// A save names the content it replaces, so an edit never overwrites a change made meanwhile.
		replaces, _ = expect["sha256"].(string)
		if len(replaces) != 64 {
			return httpx.BadRequest("saving an edit needs the SHA-256 of the content it replaces (expect.sha256)")
		}
	case "create":
		if exists, ok := expect["exists"].(bool); !ok || exists || *in.Size != 0 {
			return httpx.BadRequest(`a new file is empty and replaces nothing: size 0 and expect {"exists": false}`)
		}
	default:
		return httpx.BadRequest(`purpose is "upload", "edit", or "create"`)
	}
	ctx := r.Context()
	c, err := m.filesConn(ctx, ws)
	if err != nil {
		return err
	}
	tid, err := randomID("tr-")
	if err != nil {
		return err
	}
	t := &fileTransfer{id: tid, upload: true, workspaceID: ws.ID, deviceID: ws.DeviceID, userID: u.ID, expect: in.Expect,
		purpose: in.Purpose, replaces: replaces}
	if err := ghostTransfers.add(t); err != nil {
		return err
	}
	msg := fileFrame(ws, tid, "upload", 0)
	msg["size"] = *in.Size
	if !c.push(msg) {
		ghostTransfers.remove(tid)
		return &httpx.Error{Status: http.StatusConflict, Code: "SessionUnavailable", Message: "the device is offline"}
	}
	f, err := t.next(ctx, c, ghostReadWait)
	if err == nil && f.State != "ready" && f.State != "staged" {
		err = errors.New("the device's answer was not understood")
	}
	if err != nil {
		ghostTransfers.remove(tid)
		c.push(fileFrame(ws, tid, "cancel", 0))
		httpx.OK(w, map[string]any{"status": "failed", "error": err.Error()})
		return nil
	}
	var staged *fileOut
	if f.State == "staged" {
		staged = &f
	}
	ghostTransfers.open(t, in.Path, baseName(in.Path), *in.Size, staged)
	httpx.OK(w, map[string]any{"status": "ok", "transfer_id": tid, "chunk_bytes": fileChunkBytes,
		"href": fmt.Sprintf("/api/v1/rmm/ghost/%d/files/uploads/%s", ws.ID, tid)})
	return nil
}

// PUT /rmm/ghost/{wid}/files/uploads/{tid} (the file's bytes): streams the body to the agent's staging file, then
// moves it into place as a recorded change. The answer is the change's, as /call gives it.
func (m *module) fileUpload(w http.ResponseWriter, r *http.Request) error {
	ws, u, err := m.ownWorkspace(r)
	if err != nil {
		return err
	}
	if err := ghostPanelAllowed(ws, "files.upload"); err != nil {
		return err
	}
	t, err := ghostTransfers.claim(chi.URLParam(r, "tid"), ws, u.ID, true)
	if err != nil {
		return err
	}
	defer ghostTransfers.remove(t.id)
	ctx := r.Context()
	c, err := m.filesConn(ctx, ws)
	if err != nil {
		return err
	}
	body := http.MaxBytesReader(w, r.Body, t.size+1)
	h := sha256.New()
	var sent int64
	data := map[string]any{"workspace_id": ws.ID, "transfer_id": t.id, "path": t.path, "size": t.size}
	fail := func(why string) error {
		c.push(fileFrame(ws, t.id, "cancel", 0))
		data["error"], data["bytes"] = why, sent
		m.auditTransfer(r, ws, "upload", fmt.Sprintf("Upload to %s stopped after %d of %d bytes: %s", t.path, sent, t.size, why), false, data)
		return transferFailed(why)
	}
	staged := t.staged
	if staged == nil {
		var seq, acked uint64
		buf := make([]byte, fileChunkBytes)
		for sent < t.size {
			n, err := io.ReadFull(body, buf[:min(int64(fileChunkBytes), t.size-sent)])
			if err != nil {
				return fail(fmt.Sprintf("the browser sent %d of %d bytes", sent+int64(n), t.size))
			}
			for seq >= acked+fileWindow {
				f, err := t.next(ctx, c, fileIdle)
				if err != nil {
					return fail(err.Error())
				}
				if f.Ack != nil && *f.Ack+1 > acked {
					acked = *f.Ack + 1
				}
			}
			frame := fileFrame(ws, t.id, "data", seq)
			frame["data"] = base64.StdEncoding.EncodeToString(buf[:n])
			if !c.push(frame) {
				return fail("the device went offline")
			}
			h.Write(buf[:n])
			sent += int64(n)
			seq++
		}
		for staged == nil {
			f, err := t.next(ctx, c, fileStageWait)
			if err != nil {
				return fail(err.Error())
			}
			if f.State == "staged" {
				staged = &f
			}
		}
	}
	if n, _ := body.Read(make([]byte, 1)); n > 0 {
		return fail("the browser sent more than the upload's size")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if staged.Size == nil || *staged.Size != t.size || !strings.EqualFold(staged.SHA256, sum) {
		return fail("the device staged something other than what was sent")
	}
	params, err := json.Marshal(map[string]any{"transfer_id": t.id, "path": t.path, "size": t.size, "sha256": sum})
	if err != nil {
		return err
	}
	summary := fmt.Sprintf("Upload %s to %s (%d bytes, SHA-256 %s)", t.name, parentOf(t.path), t.size, sum)
	switch t.purpose {
	case "edit":
		summary = fmt.Sprintf("Save edits to %s (%d bytes, SHA-256 %s; was %s)", t.path, t.size, sum, t.replaces)
	case "create":
		summary = "Create empty file " + t.path
	}
	return m.sendGhost(w, r, ws, u, ghostSend{operation: "files.upload", params: params, expect: t.expect, summary: summary})
}
