package rmm

// The file library on devices (docs/agent-protocol.md section 15): the IT folder setting, the policy section
// "library", library files in script jobs and Send now, the agent's download endpoint, and what agents report.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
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

// libraryMinAgent is the first agent version with the file library (capability file_library).
const libraryMinAgent = "0.1.38"

// PolicyFile is an entry of a policy's Files section: a library file devices under the policy keep.
type PolicyFile struct {
	ID       string `json:"id"`
	FileID   int64  `json:"file_id"`
	Disabled bool   `json:"disabled,omitempty"`
}

// libEntry is a library file as agents are told about it (section 15.2).
type libEntry struct {
	Variable  string  `json:"variable,omitempty"` // jobs only
	FileID    int64   `json:"file_id"`
	VersionID int64   `json:"version_id"`
	Version   int     `json:"-"`
	Name      string  `json:"name"`
	SHA256    string  `json:"sha256"`
	Size      int64   `json:"size"`
	Hidden    bool    `json:"hidden"`
	Unpack    string  `json:"unpack"`
	Path      *string `json:"path,omitempty"`
	Title     string  `json:"-"` // the file's name in the library
}

// libraryEntries loads the current versions of files available to a client. Files that do not exist, have no
// version, or are not available to the client are left out; missing lists them.
func (m *module) libraryEntries(ctx context.Context, clientID int64, ids []int64) (map[int64]libEntry, error) {
	out := map[int64]libEntry{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := m.a.DB.Query(ctx, `select f.id, f.name, f.file_name, f.hidden, f.unpack, f.unpack_path, v.id, v.version, v.sha256, v.size
		from library_files f join library_versions v on v.id = f.current_version_id
		where f.id = any($1) and (f.all_clients or exists(select 1 from library_file_clients lc where lc.file_id = f.id and lc.client_id = $2))`,
		ids, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e libEntry
		if err := rows.Scan(&e.FileID, &e.Title, &e.Name, &e.Hidden, &e.Unpack, &e.Path, &e.VersionID, &e.Version, &e.SHA256, &e.Size); err != nil {
			return nil, err
		}
		out[e.FileID] = e
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- IT folder

type itFolderSetting struct {
	Path string `json:"path"`
}

// itFolderFor is the IT folder of a client's devices: the client's own, the instance's, or the default.
func (m *module) itFolderFor(ctx context.Context, clientID int64) (string, error) {
	var own, global *string
	if err := m.a.DB.QueryRow(ctx, `select (select it_folder from clients where id = $1), (select value ->> 'path' from settings where key = 'it_folder')`,
		clientID).Scan(&own, &global); err != nil {
		return "", err
	}
	switch {
	case own != nil && *own != "":
		return *own, nil
	case global != nil && *global != "":
		return *global, nil
	}
	return defaultITFolder, nil
}

// itFolders lists every IT folder devices may have: the default, the instance's, and clients' own.
func (m *module) itFolders(ctx context.Context) []string {
	out := []string{defaultITFolder}
	rows, err := m.a.DB.Query(ctx, `select value ->> 'path' from settings where key = 'it_folder'
		union select it_folder from clients where it_folder is not null`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var p *string
		if rows.Scan(&p) == nil && p != nil && *p != "" && !slices.Contains(out, *p) {
			out = append(out, *p)
		}
	}
	return out
}

// unpackClash says why a file may not be unpacked into path with an IT folder: the agent replaces everything in an
// unpack folder, so it may not be the IT folder, around it, or in its Library.
func unpackClash(path, itFolder string) string {
	switch {
	case samePathOrInside(itFolder, path):
		return fmt.Sprintf("%s is the IT folder %s or a folder around it", path, itFolder)
	case samePathOrInside(path, itFolder+`\Library`):
		return fmt.Sprintf("%s is inside the library folder %s\\Library, which the agent manages", path, itFolder)
	}
	return ""
}

// checkUnpackFolders refuses unpack folders that clash with any IT folder, or (with itFolder) IT folders that clash
// with any file's unpack folder.
func (m *module) checkUnpackFolders(ctx context.Context, unpackPath *string, itFolder string) error {
	if unpackPath != nil {
		for _, f := range m.itFolders(ctx) {
			if why := unpackClash(*unpackPath, f); why != "" {
				return httpx.BadRequest("The folder to unpack into: " + why)
			}
		}
		return nil
	}
	rows, err := m.a.DB.Query(ctx, `select name, unpack_path from library_files where unpack_path is not null`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, p string
		if rows.Scan(&name, &p) == nil {
			if why := unpackClash(p, itFolder); why != "" {
				return httpx.Conflict(fmt.Sprintf("%q unpacks into %s, which clashes with that IT folder: %s", name, p, why))
			}
		}
	}
	return rows.Err()
}

// GET /rmm/it-folder
func (m *module) getITFolder(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var s itFolderSetting
	if _, err := m.a.GetSetting(ctx, "it_folder", &s); err != nil {
		return err
	}
	args := []any{}
	cond := access.FilterArgs(r, "id", &args, false)
	clients, err := m.a.QueryMaps(ctx, `select id as client_id, name as client_name, it_folder as path from clients
		where it_folder is not null and archived_at is null and `+cond+` order by lower(name)`, args...)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"path": nonEmpty(s.Path, defaultITFolder), "default": defaultITFolder, "clients": clients})
	return nil
}

// PUT /rmm/it-folder {path} [admin]
func (m *module) putITFolder(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Path *string `json:"path"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var old itFolderSetting
	_, _ = m.a.GetSetting(ctx, "it_folder", &old)
	path := defaultITFolder
	if in.Path != nil && strings.TrimSpace(*in.Path) != "" {
		p, err := normalizeDevicePath(*in.Path, "The IT folder")
		if err != nil {
			return httpx.BadRequest(err.Error())
		}
		path = p
	}
	if err := m.checkUnpackFolders(ctx, nil, path); err != nil {
		return err
	}
	if err := m.a.SetSetting(ctx, "it_folder", itFolderSetting{Path: path}); err != nil {
		return err
	}
	if prev := nonEmpty(old.Path, defaultITFolder); prev != path {
		m.a.Audit(r, "update", "settings", "it_folder", 0, fmt.Sprintf("Changed the IT folder from %s to %s", prev, path))
	}
	m.refreshPolicies()
	httpx.OK(w, map[string]any{"path": path, "default": defaultITFolder})
	return nil
}

// PUT /rmm/clients/{id}/it-folder {path} [admin]: empty or null removes the client's own folder.
func (m *module) putClientITFolder(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Path *string `json:"path"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var path *string
	if in.Path != nil && strings.TrimSpace(*in.Path) != "" {
		p, err := normalizeDevicePath(*in.Path, "The IT folder")
		if err != nil {
			return httpx.BadRequest(err.Error())
		}
		path = &p
		if err := m.checkUnpackFolders(ctx, nil, p); err != nil {
			return err
		}
	}
	var name string
	var old *string
	if err := m.a.DB.QueryRow(ctx, `select name, it_folder from clients where id = $1`, id).Scan(&name, &old); err != nil {
		return notFoundErr(err, "client")
	}
	if _, err := m.a.DB.Exec(ctx, `update clients set it_folder = $2 where id = $1`, id, path); err != nil {
		return err
	}
	if deref(old) != deref(path) {
		summary := "Removed " + name + "'s own IT folder; its devices use the instance's"
		if path != nil {
			summary = "Set " + name + "'s IT folder to " + *path
		}
		m.a.Audit(r, "update", "client", id, id, summary)
	}
	m.refreshPolicies()
	effective, err := m.itFolderFor(ctx, id)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"client_id": id, "path": path, "effective": effective})
	return nil
}

func notFoundErr(err error, what string) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound(what)
	}
	return err
}

// ---------------------------------------------------------------- policy

// applyLibrary adds the agent's library section (section 15.2): the client's IT folder and the current version of
// each file the device's policies keep, among those available to its client.
func (m *module) applyLibrary(ctx context.Context, ep *effectivePolicy, clientID int64) error {
	var ids []int64
	for _, f := range ep.Cfg.Files {
		if !f.Disabled && f.FileID > 0 && !slices.Contains(ids, f.FileID) {
			ids = append(ids, f.FileID)
		}
	}
	entries, err := m.libraryEntries(ctx, clientID, ids)
	if err != nil {
		return err
	}
	folder, err := m.itFolderFor(ctx, clientID)
	if err != nil {
		return err
	}
	files := []libEntry{}
	for _, id := range ids {
		if e, ok := entries[id]; ok {
			files = append(files, e)
		}
	}
	ep.AgentCfg["library"] = map[string]any{"folder": folder, "files": files}
	ep.AgentVer = agentConfigVersion(ep.AgentCfg)
	return nil
}

// ---------------------------------------------------------------- jobs

// libraryRef is a script variable that names a library file.
type libraryRef struct {
	Variable string
	FileID   int64
}

// libraryJobFiles resolves the library files a job names for a device: each must exist, have a version, and be
// available to the device's client, and the device's agent must have the file library. The error says why not, for the
// technician (a manual run) or the failed job (a scheduled one).
func (m *module) libraryJobFiles(ctx context.Context, deviceID int64, refs []libraryRef, runAs string) ([]libEntry, *httpx.Error) {
	if len(refs) == 0 {
		return nil, nil
	}
	if len(refs) > 20 {
		return nil, httpx.BadRequest("a job can name at most 20 library files")
	}
	var clientID int64
	var clientName string
	if err := m.a.DB.QueryRow(ctx, `select d.client_id, c.name from devices d join clients c on c.id = d.client_id where d.id = $1`, deviceID).
		Scan(&clientID, &clientName); err != nil {
		return nil, httpx.NotFound("device")
	}
	ok, version, err := m.agentCan(ctx, deviceID, "file_library", libraryMinAgent)
	if err != nil {
		return nil, &httpx.Error{Status: http.StatusInternalServerError, Message: "could not read the device's agent version"}
	}
	if !ok {
		return nil, &httpx.Error{Status: http.StatusConflict, Code: "AgentTooOld",
			Message: fmt.Sprintf("this device's agent (%s) is too old for library files; they need agent %s or later", nonEmpty(version, "unknown version"), libraryMinAgent)}
	}
	ids := make([]int64, 0, len(refs))
	for _, ref := range refs {
		ids = append(ids, ref.FileID)
	}
	entries, err := m.libraryEntries(ctx, clientID, ids)
	if err != nil {
		return nil, &httpx.Error{Status: http.StatusInternalServerError, Message: "could not read the file library"}
	}
	out := make([]libEntry, 0, len(refs))
	for _, ref := range refs {
		e, ok := entries[ref.FileID]
		if !ok {
			// Named only when the technician may see the file; otherwise it does not exist for them (review A2-24).
			var name string
			args := []any{ref.FileID}
			scope := libraryScopeCtx(ctx, &args)
			if m.a.DB.QueryRow(ctx, `select f.name from library_files f where f.id = $1 and `+scope, args...).Scan(&name) != nil {
				return nil, httpx.BadRequest(fmt.Sprintf("variable %s names a library file that does not exist", ref.Variable))
			}
			return nil, httpx.BadRequest(fmt.Sprintf("%s (variable %s) is not available to %s, or has no version yet", name, ref.Variable, clientName))
		}
		if e.Hidden && runAs == "user" {
			return nil, httpx.BadRequest(fmt.Sprintf("%s (variable %s) is hidden from users; run the script as system", e.Title, ref.Variable))
		}
		e.Variable = ref.Variable
		out = append(out, e)
	}
	return out, nil
}

// POST /rmm/library/{id}/send {device_ids}: Send now, the current version to chosen devices (library_fetch).
func (m *module) sendLibraryFile(w http.ResponseWriter, r *http.Request) error {
	ctx, u := r.Context(), auth.From(r.Context())
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.libraryVisible(r, id); err != nil {
		return err
	}
	var in struct {
		DeviceIDs []int64 `json:"device_ids"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.DeviceIDs = slices.Compact(slices.Sorted(slices.Values(in.DeviceIDs)))
	if len(in.DeviceIDs) == 0 {
		return httpx.BadRequest("choose at least one device")
	}
	if len(in.DeviceIDs) > 500 {
		return httpx.BadRequest("send to at most 500 devices at once")
	}
	s, _, _, err := m.loadLibraryState(ctx, m.a.DB, id, false)
	if err != nil {
		return err
	}
	args := []any{in.DeviceIDs}
	cond := access.FilterArgs(r, "d.client_id", &args, false)
	rows, err := m.a.DB.Query(ctx, `select d.id, coalesce(d.display_name, d.hostname), d.approval from devices d where d.id = any($1) and `+cond, args...)
	if err != nil {
		return err
	}
	type dev struct {
		id             int64
		name, approval string
	}
	var devs []dev
	for rows.Next() {
		var d dev
		if rows.Scan(&d.id, &d.name, &d.approval) == nil {
			devs = append(devs, d)
		}
	}
	rows.Close()
	skipped := []map[string]any{}
	if len(devs) < len(in.DeviceIDs) {
		found := map[int64]bool{}
		for _, d := range devs {
			found[d.id] = true
		}
		for _, id := range in.DeviceIDs {
			if !found[id] {
				skipped = append(skipped, map[string]any{"device_id": id, "device_name": nil, "reason": "not found, or not one of your clients' devices"})
			}
		}
	}
	queued := 0
	for _, d := range devs {
		if d.approval != "approved" {
			skipped = append(skipped, map[string]any{"device_id": d.id, "device_name": d.name, "reason": "the device is not approved"})
			continue
		}
		files, ferr := m.libraryJobFiles(ctx, d.id, []libraryRef{{Variable: "", FileID: id}}, "system")
		if ferr != nil {
			skipped = append(skipped, map[string]any{"device_id": d.id, "device_name": d.name, "reason": ferr.Message})
			continue
		}
		if _, err := m.createJob(ctx, jobSpec{DeviceID: d.id, Kind: "library_fetch", Name: "Send " + s.Name, CreatedBy: u.ID, Timeout: 4 * 3600,
			Payload: map[string]any{"files": files}}); err != nil {
			return err
		}
		queued++
	}
	if queued > 0 {
		m.a.Audit(r, "send", "library_file", id, auditClient(*s), fmt.Sprintf("Sent %s to %d devices", s.Name, queued))
	}
	httpx.OK(w, map[string]any{"queued": queued, "skipped": skipped})
	return nil
}

// ---------------------------------------------------------------- agent download

// GET /agent/v1/library/{version}: a version's content for a device whose client the file is available to.
func (m *module) agentLibraryDownload(w http.ResponseWriter, r *http.Request) error {
	dev, err := m.authDevice(r)
	if err != nil {
		return err
	}
	vid, err := strconv.ParseInt(chi.URLParam(r, "version"), 10, 64)
	if err != nil || vid <= 0 {
		return agentErr(http.StatusNotFound, "not_found", "no such version")
	}
	if dev.Approval != "approved" {
		return agentErr(http.StatusForbidden, "not_in_scope", "the device is not approved")
	}
	var sum string
	var inScope bool
	var created time.Time
	err = m.a.DB.QueryRow(r.Context(), `select v.sha256, v.created_at, (f.all_clients or exists(select 1 from library_file_clients lc
			where lc.file_id = f.id and lc.client_id = $2))
		from library_versions v join library_files f on f.id = v.file_id where v.id = $1`, vid, dev.ClientID).Scan(&sum, &created, &inScope)
	if errors.Is(err, pgx.ErrNoRows) {
		return agentErr(http.StatusNotFound, "not_found", "no such version")
	}
	if err != nil {
		return err
	}
	if !inScope {
		return agentErr(http.StatusForbidden, "not_in_scope", "this file is not available to the device's client")
	}
	path, err := m.libraryBlob(sum)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return agentErr(http.StatusNotFound, "not_found", "the version's content is missing on the server")
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Kajigger-SHA256", sum)
	http.ServeContent(w, r, "", created, f)
	return nil
}

// ---------------------------------------------------------------- what agents report

type libraryReport struct {
	Folder  map[string]any `json:"folder"`
	Files   []struct {
		FileID     int64          `json:"file_id"`
		VersionID  int64          `json:"version_id"`
		Path       string         `json:"path"`
		State      string         `json:"state"`
		Error      string         `json:"error"`
		Sources    []string       `json:"sources"`
		CheckedAt  *string        `json:"checked_at"`
		LastUsedAt *string        `json:"last_used_at"`
		Signature  map[string]any `json:"signature"`
	} `json:"files"`
	Foreign []string `json:"foreign"`
}

var libraryStates = map[string]bool{"present": true, "waiting": true, "downloading": true, "failed": true}
var signatureStates = map[string]bool{"valid": true, "unsigned": true, "invalid": true, "untrusted": true}

// ingestLibrary stores a device's library section (15.6): one row per library file, the folder state, and the first
// signature reported for each version. Everything in it is the agent's word: texts are cut, unknown values dropped.
func (m *module) ingestLibrary(ctx context.Context, c *agentConn, data json.RawMessage) error {
	var rep libraryReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return err
	}
	folder := map[string]any{}
	for _, k := range []string{"configured", "path", "detail"} {
		if s, ok := rep.Folder[k].(string); ok {
			folder[k] = truncate(s, 1000)
		}
	}
	if s, _ := rep.Folder["state"].(string); s == "ok" || s == "problem" {
		folder["state"] = s
	}
	var writable []string
	if list, ok := rep.Folder["writable_by_others"].([]any); ok {
		for _, v := range list {
			if s, ok := v.(string); ok && len(writable) < 20 {
				writable = append(writable, truncate(s, 400))
			}
		}
	}
	folder["writable_by_others"] = writable
	foreign := []string{}
	for _, s := range rep.Foreign {
		if len(foreign) < 50 {
			foreign = append(foreign, truncate(s, 400))
		}
	}
	report, _ := json.Marshal(map[string]any{"folder": folder, "foreign": foreign})
	var deviceName string
	_ = m.a.DB.QueryRow(ctx, `select coalesce(display_name, hostname) from devices where id = $1`, c.deviceID).Scan(&deviceName)
	// Images the device's configurations name (16.11) are library files too: the agent lists them here, and they are
	// in the device's scope while a part sent to it names them.
	var cfgFiles map[int64]bool
	if ep, err := m.cachedPolicy(ctx, c.deviceID); err == nil {
		cfgFiles = ep.configFileIDs()
	}
	return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `update devices set library_report = $2::text::jsonb, library_reported_at = now() where id = $1`,
			c.deviceID, string(report)); err != nil {
			return err
		}
		seen, kept := []int64{}, []int64{} // kept: the files stored, which are in the device's scope
		for i, f := range rep.Files {
			if i >= 1000 || f.FileID <= 0 || !libraryStates[f.State] || slices.Contains(seen, f.FileID) {
				continue
			}
			seen = append(seen, f.FileID)
			sources := []string{}
			for _, s := range f.Sources {
				if (s == "policy" || s == "job") && !slices.Contains(sources, s) {
					sources = append(sources, s)
				}
			}
			if cfgFiles[f.FileID] {
				sources = append(sources, "configuration")
			}
			tag, err := tx.Exec(ctx, `insert into device_library_files(device_id, file_id, version_id, path, state, error, sources, checked_at, last_used_at)
				select $1, $2, nullif($3, 0), nullif($4, ''), $5, nullif($6, ''), $7, $8::text::timestamptz, $9::text::timestamptz
				where exists(select 1 from library_files lf where lf.id = $2 and ($10 or lf.all_clients or exists(select 1 from library_file_clients lc
					join devices d on d.client_id = lc.client_id where lc.file_id = lf.id and d.id = $1)))
				on conflict (device_id, file_id) do update set version_id = excluded.version_id, path = excluded.path, state = excluded.state,
					error = excluded.error, sources = excluded.sources, checked_at = excluded.checked_at, last_used_at = excluded.last_used_at,
					updated_at = now()`,
				c.deviceID, f.FileID, f.VersionID, truncate(f.Path, 1000), f.State, truncate(f.Error, 2000), sources,
				validTimestamp(f.CheckedAt), validTimestamp(f.LastUsedAt), cfgFiles[f.FileID])
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				kept = append(kept, f.FileID)
			}
			if st, _ := f.Signature["status"].(string); signatureStates[st] && f.VersionID > 0 {
				signer, _ := f.Signature["signer"].(string)
				sig, _ := json.Marshal(map[string]any{"status": st, "signer": truncate(signer, 500), "device_id": c.deviceID,
					"device_name": deviceName, "reported_at": time.Now().UTC()})
				// Kept only from a device whose client the file is available to (review B-07, like the row above): a device
				// cannot label the signature of a file it could not have downloaded. The first report still wins, and names
				// its device.
				if _, err := tx.Exec(ctx, `update library_versions v set signature = $3::text::jsonb
					where v.id = $1 and v.file_id = $2 and v.signature is null and exists(select 1 from library_files lf where lf.id = v.file_id
						and (lf.all_clients or exists(select 1 from library_file_clients lc join devices d on d.client_id = lc.client_id
							where lc.file_id = lf.id and d.id = $4)))`,
					f.VersionID, f.FileID, string(sig), c.deviceID); err != nil {
					return err
				}
			}
		}
		_, err := tx.Exec(ctx, `delete from device_library_files where device_id = $1 and not (file_id = any($2))`, c.deviceID, kept)
		return err
	})
}

// GET /rmm/devices/{id}/library: the device's IT folder and library files as its agent last reported them.
func (m *module) deviceLibrary(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var clientID int64
	var report []byte
	var reportedAt *time.Time
	err = m.a.DB.QueryRow(ctx, `select client_id, library_report, library_reported_at from devices where id = $1`, id).Scan(&clientID, &report, &reportedAt)
	if err != nil {
		return notFoundErr(err, "device")
	}
	if err := access.Allowed(r, &clientID, false); err != nil {
		return err
	}
	supported, _, err := m.agentCan(ctx, id, "file_library", libraryMinAgent)
	if err != nil {
		return err
	}
	folder, err := m.itFolderFor(ctx, clientID)
	if err != nil {
		return err
	}
	out := map[string]any{"supported": supported, "folder": nil, "foreign": []string{}, "reported_at": reportedAt,
		"configured_folder": folder}
	var rep map[string]any
	if json.Unmarshal(report, &rep) == nil {
		out["folder"], out["foreign"] = rep["folder"], rep["foreign"]
	}
	files, err := m.a.QueryMaps(ctx, `select d.file_id, f.name, f.file_name, d.version_id, v.version, d.version_id = f.current_version_id as current,
			d.path, d.state, d.error, d.sources, d.checked_at, d.last_used_at, d.updated_at
		from device_library_files d join library_files f on f.id = d.file_id left join library_versions v on v.id = d.version_id
		where d.device_id = $1 order by lower(f.name)`, id)
	if err != nil {
		return err
	}
	out["files"] = files
	httpx.OK(w, out)
	return nil
}

// GET /rmm/library/{id}/devices: devices that keep the file by policy or reported it, with their state.
func (m *module) libraryFileDevices(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.libraryVisible(r, id); err != nil {
		return err
	}
	var allClients bool
	var current *int64
	if err := m.a.DB.QueryRow(ctx, `select all_clients, current_version_id from library_files where id = $1`, id).Scan(&allClients, &current); err != nil {
		return notFoundErr(err, "library file")
	}
	args := []any{id}
	cond := access.FilterArgs(r, "d.client_id", &args, false)
	if v := r.URL.Query().Get("client_id"); v != "" {
		cid, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return httpx.BadRequest("client_id must be a number")
		}
		args = append(args, cid)
		cond += fmt.Sprintf(" and d.client_id = $%d", len(args))
	}
	// Candidates: approved devices of the clients the file is available to (whose policy may keep it), and every
	// device that reported it.
	rows, err := m.a.QueryMaps(ctx, `select d.id as device_id, coalesce(d.display_name, d.hostname) as device_name, d.client_id, c.name as client_name,
			coalesce(d.agent_version, '') as agent_version, l.version_id, v.version, l.state, l.error, l.path, l.sources, l.checked_at, l.last_used_at,
			l.file_id is not null as reported
		from devices d join clients c on c.id = d.client_id
		left join device_library_files l on l.device_id = d.id and l.file_id = $1
		left join library_versions v on v.id = l.version_id
		where `+cond+` and (l.file_id is not null or d.approval = 'approved' and c.archived_at is null and (
			(select all_clients from library_files where id = $1)
			or exists(select 1 from library_file_clients lc where lc.file_id = $1 and lc.client_id = d.client_id)))
		order by lower(c.name), lower(coalesce(d.display_name, d.hostname)) limit 5000`, args...)
	if err != nil {
		return err
	}
	want := r.URL.Query().Get("state")
	items := []map[string]any{}
	for _, row := range rows {
		did, _ := row["device_id"].(int64)
		reported := row["reported"] == true
		keeps := false
		usedByConfig := false
		if ep, err := m.cachedPolicy(ctx, did); err == nil {
			for _, f := range ep.Cfg.Files {
				if f.FileID == id && !f.Disabled {
					keeps = true
				}
			}
			usedByConfig = ep.configFileIDs()[id]
		}
		if !reported && !keeps && !usedByConfig {
			continue
		}
		state, _ := row["state"].(string)
		vid, _ := row["version_id"].(int64)
		switch {
		case !reported, state == "waiting", state == "downloading":
			state = "pending"
		case state == "present" && (current == nil || vid != *current):
			state = "pending" // an older version, replaced soon
		}
		if want != "" && want != state {
			continue
		}
		ver, _ := row["agent_version"].(string)
		row["agent_supported"] = ver != "" && cmpVersion(ver, libraryMinAgent) >= 0
		row["online"] = m.hub.online(did)
		row["state"] = state
		row["kept_by_policy"] = keeps
		row["used_by_configuration"] = usedByConfig
		delete(row, "reported")
		delete(row, "agent_version")
		items = append(items, row)
	}
	total := len(items)
	offset, limit := httpx.QInt(r, "offset", 0, 0, 1<<30), httpx.QInt(r, "limit", 200, 1, 1000)
	if offset > len(items) {
		offset = len(items)
	}
	items = items[offset:min(len(items), offset+limit)]
	httpx.OK(w, httpx.List{Items: items, Total: int64(total)})
	return nil
}

// onLibraryEvent records an agent's library event (15.7) in the device's activity.
func (m *module) onLibraryEvent(ctx context.Context, c *agentConn, severity, message string, data map[string]any) {
	action, _ := data["action"].(string)
	m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "library." + nonEmpty(action, "event"), Severity: severity,
		Message: nonEmpty(message, "File library: "+action), Data: boundEventData(data)})
}

// decodeOptional reads a JSON body that may be empty.
func decodeOptional(r *http.Request, v any) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return httpx.BadRequest("could not read request body")
	}
	if strings.TrimSpace(string(body)) == "" {
		return nil
	}
	if err := json.Unmarshal(body, v); err != nil {
		return httpx.BadRequest("invalid JSON: " + err.Error())
	}
	return nil
}
