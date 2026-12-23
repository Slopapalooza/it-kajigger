package rmm

// File library (docs/api/rmm.md "File library", docs/plans/file-library.md): files technicians upload once, with
// numbered versions, available to all clients or to chosen ones, which devices keep in their IT folder (policy), fetch
// for a script (a "file" variable), or receive ahead of time (Send now). The agent side is docs/agent-protocol.md
// section 15.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit"
)

func (m *module) mountLibrary(r chi.Router) {
	h := httpx.H
	r.Get("/", h(m.listLibrary))
	r.Post("/", h(m.createLibraryFile))
	r.Post("/uploads", h(m.startLibraryUpload))
	r.Get("/uploads/{uid}", h(m.getLibraryUpload))
	r.Put("/uploads/{uid}", h(m.putLibraryChunk))
	r.Delete("/uploads/{uid}", h(m.cancelLibraryUpload))
	r.Get("/{id}", h(m.getLibraryFile))
	r.Patch("/{id}", h(m.updateLibraryFile))
	r.Delete("/{id}", h(m.deleteLibraryFile))
	r.Post("/{id}/versions", h(m.addLibraryVersion))
	r.Post("/{id}/versions/{vid}/current", h(m.makeLibraryVersionCurrent))
	r.Delete("/{id}/versions/{vid}", h(m.deleteLibraryVersion))
	r.Get("/{id}/versions/{vid}/download", h(m.downloadLibraryVersion))
	r.Get("/{id}/versions/{vid}/entries", h(m.libraryVersionEntries))
	r.Post("/{id}/versions/{vid}/virustotal", h(m.libraryVersionVirusTotal))
	r.Get("/{id}/devices", h(m.libraryFileDevices))
	r.Post("/{id}/send", h(m.sendLibraryFile))
}

// ---------------------------------------------------------------- reading

const libFileSelect = `select f.id, f.name, f.file_name, f.description, f.all_clients, f.hidden, f.unpack, f.unpack_path,
	f.current_version_id, f.created_at, f.updated_at,
	(select u.name from users u where u.id = f.created_by) as created_by_name,
	(select u.name from users u where u.id = f.updated_by) as updated_by_name,
	coalesce((select jsonb_agg(jsonb_build_object('id', c.id, 'name', c.name) order by lower(c.name)) from library_file_clients lc
		join clients c on c.id = lc.client_id where lc.file_id = f.id), '[]'::jsonb) as clients,
	(select count(*) from library_versions v where v.file_id = f.id) as version_count,
	(select count(*) from device_library_files d where d.file_id = f.id and d.state = 'present'
		and d.version_id = f.current_version_id) as devices_present,
	(select count(*) from device_library_files d where d.file_id = f.id and d.state = 'failed') as devices_failed,
	(select count(*) from device_library_files d where d.file_id = f.id and (d.state in ('waiting', 'downloading')
		or d.state = 'present' and d.version_id is distinct from f.current_version_id)) as devices_pending
	from library_files f`

const libVersionSelect = `select v.id, v.file_id, v.version, v.size, v.sha256, v.original_name, v.note, v.is_zip, v.zip_problem,
	v.zip_entries, v.zip_unpacked, v.signature, v.created_at, (select u.name from users u where u.id = v.uploaded_by) as uploaded_by_name
	from library_versions v`

// libraryScopeSQL limits files to those a technician limited to selected clients may see: available to every client,
// or to one of theirs. args gets the client list.
func libraryScopeSQL(r *http.Request, args *[]any) string {
	return libraryScopeFor(access.Clients(r), args)
}

// libraryScopeCtx is libraryScopeSQL for the technician in ctx; "true" when there is none (scheduled work).
func libraryScopeCtx(ctx context.Context, args *[]any) string {
	u := auth.From(ctx)
	if u == nil || u.AllClients {
		return "true"
	}
	clients := u.ClientIDs
	if clients == nil {
		clients = []int64{}
	}
	return libraryScopeFor(clients, args)
}

// libraryScopeFor limits files to the given clients' (nil = no limit).
func libraryScopeFor(clients []int64, args *[]any) string {
	if clients == nil {
		return "true"
	}
	*args = append(*args, clients)
	return fmt.Sprintf("(f.all_clients or exists(select 1 from library_file_clients lc where lc.file_id = f.id and lc.client_id = any($%d::bigint[])))", len(*args))
}

// libraryVisible refuses a file the technician may not see (404, as if it did not exist).
func (m *module) libraryVisible(r *http.Request, id int64) error {
	args := []any{id}
	cond := libraryScopeSQL(r, &args)
	var ok bool
	if err := m.a.DB.QueryRow(r.Context(), `select exists(select 1 from library_files f where f.id = $1 and `+cond+`)`, args...).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return httpx.NotFound("library file")
	}
	return nil
}

var librarySorts = map[string]string{
	"name": "lower(f.name)", "file_name": "lower(f.file_name)", "updated_at": "f.updated_at", "created_at": "f.created_at",
	"size": "(select v.size from library_versions v where v.id = f.current_version_id)",
}

// GET /rmm/library
func (m *module) listLibrary(w http.ResponseWriter, r *http.Request) error {
	ctx, q := r.Context(), r.URL.Query()
	args := []any{}
	conds := []string{libraryScopeSQL(r, &args)}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		args = append(args, "%"+strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s)+"%", strings.ToLower(s))
		n := len(args)
		conds = append(conds, fmt.Sprintf(`(f.name ilike $%d or f.file_name ilike $%d or coalesce(f.description, '') ilike $%d
			or exists(select 1 from library_versions v where v.file_id = f.id and v.sha256 like $%d || '%%'))`, n-1, n-1, n-1, n))
	}
	if v := q.Get("client_id"); v != "" {
		cid, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return httpx.BadRequest("client_id must be a number")
		}
		args = append(args, cid)
		conds = append(conds, fmt.Sprintf("(f.all_clients or exists(select 1 from library_file_clients lc where lc.file_id = f.id and lc.client_id = $%d))", len(args)))
	}
	order := "lower(f.name), f.id"
	if s := q.Get("sort"); s != "" {
		desc := strings.HasPrefix(s, "-")
		if col, ok := librarySorts[strings.TrimPrefix(s, "-")]; ok {
			order = col
			if desc {
				order += " desc nulls last"
			}
			order += ", f.id"
		}
	}
	where := strings.Join(conds, " and ")
	var total int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) from library_files f where `+where, args...).Scan(&total); err != nil {
		return err
	}
	limit, offset := httpx.QInt(r, "limit", 100, 1, 500), httpx.QInt(r, "offset", 0, 0, 1<<30)
	rows, err := m.a.QueryMaps(ctx, libFileSelect+` where `+where+` order by `+order+fmt.Sprintf(" limit %d offset %d", limit, offset), args...)
	if err != nil {
		return err
	}
	uses, err := m.libraryUses(ctx)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if err := m.decorateLibraryRow(ctx, row, uses, false); err != nil {
			return err
		}
	}
	httpx.OK(w, httpx.List{Items: rows, Total: total})
	return nil
}

// decorateLibraryRow shapes a file row: current_version, devices, used_by_count (and with detail, versions and used_by).
func (m *module) decorateLibraryRow(ctx context.Context, row map[string]any, uses map[int64][]libraryUse, detail bool) error {
	id, _ := row["id"].(int64)
	row["devices"] = map[string]any{"present": row["devices_present"], "pending": row["devices_pending"], "failed": row["devices_failed"]}
	delete(row, "devices_present")
	delete(row, "devices_pending")
	delete(row, "devices_failed")
	row["used_by_count"] = len(uses[id])
	versions, err := m.a.QueryMaps(ctx, libVersionSelect+` where v.file_id = $1 order by v.version desc`, id)
	if err != nil {
		return err
	}
	cur, _ := row["current_version_id"].(int64)
	delete(row, "current_version_id")
	row["current_version"] = nil
	row["is_zip"] = false
	vtOn := jit.ReputationOn(ctx, m.a)
	for _, v := range versions {
		m.shapeLibraryVersion(ctx, v, cur, vtOn)
		if v["current"] == true {
			row["current_version"] = v
			row["is_zip"] = v["is_zip"]
		}
	}
	if detail {
		row["versions"] = versions
		used := uses[id]
		if used == nil {
			used = []libraryUse{}
		}
		row["used_by"] = used
	}
	return nil
}

// shapeLibraryVersion turns a version row into its API shape (docs/api/rmm.md).
func (m *module) shapeLibraryVersion(ctx context.Context, v map[string]any, current int64, vtOn bool) {
	id, _ := v["id"].(int64)
	v["current"] = id == current
	if v["is_zip"] == true {
		v["zip"] = map[string]any{"entries": v["zip_entries"], "unpacked_size": v["zip_unpacked"], "problem": v["zip_problem"]}
	} else {
		v["zip"] = nil
	}
	delete(v, "zip_entries")
	delete(v, "zip_unpacked")
	delete(v, "zip_problem")
	v["virustotal"] = nil
	if sum, _ := v["sha256"].(string); vtOn && sum != "" {
		if rep, ok := jit.CachedHashReputation(ctx, m.a, sum); ok {
			v["virustotal"] = reputationJSON(rep)
		} else {
			v["virustotal"] = map[string]any{"state": "pending", "flagged": false, "link": "https://www.virustotal.com/gui/file/" + sum}
		}
	}
}

// checkFlagged refuses content VirusTotal flags (409 Flagged with the result) unless the technician confirmed: devices
// get a current version within minutes. Without a VirusTotal key there is nothing to check.
func (m *module) checkFlagged(ctx context.Context, sum string, confirmed bool) error {
	if confirmed || !jit.ReputationOn(ctx, m.a) {
		return nil
	}
	rep, ok := jit.CachedHashReputation(ctx, m.a, sum)
	if !ok {
		rep = jit.HashReputation(ctx, m.a, sum, false, 0)
	}
	if !rep.Flagged() {
		return nil
	}
	return &httpx.Error{Status: http.StatusConflict, Code: "Flagged",
		Message: fmt.Sprintf("VirusTotal flags this file (%d malicious, %d suspicious); confirm to send it to devices anyway", rep.Malicious, rep.Suspicious),
		Fields:  map[string]any{"virustotal": reputationJSON(rep)}}
}

func reputationJSON(r jit.Reputation) map[string]any {
	return map[string]any{"state": r.State, "reason": r.Reason, "malicious": r.Malicious, "suspicious": r.Suspicious,
		"harmless": r.Harmless, "undetected": r.Undetected, "fetched_at": r.FetchedAt, "link": r.Link, "flagged": r.Flagged()}
}

func (m *module) libraryRow(ctx context.Context, id int64, detail bool) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, libFileSelect+` where f.id = $1`, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("library file")
	}
	if err != nil {
		return nil, err
	}
	uses, err := m.libraryUses(ctx)
	if err != nil {
		return nil, err
	}
	return row, m.decorateLibraryRow(ctx, row, uses, detail)
}

// GET /rmm/library/{id}
func (m *module) getLibraryFile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.libraryVisible(r, id); err != nil {
		return err
	}
	row, err := m.libraryRow(r.Context(), id, true)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- where files are used

type libraryUse struct {
	Kind   string `json:"kind"` // policy | script | task | configuration
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// libraryUses finds every policy, script, scheduled task, and configuration that names a library file: a policy's Files
// section, a script variable of type file (its default, or the value a policy's scheduled script or a task gives it),
// and a configuration's wallpaper part.
func (m *module) libraryUses(ctx context.Context) (map[int64][]libraryUse, error) {
	out := map[int64][]libraryUse{}
	add := func(fileID int64, u libraryUse) {
		for _, have := range out[fileID] {
			if have == u {
				return
			}
		}
		out[fileID] = append(out[fileID], u)
	}
	// Scripts with file variables.
	fileVars := map[int64]map[string]bool{} // script id -> variable names of type file
	rows, err := m.a.DB.Query(ctx, `select id, name, variables from scripts where archived_at is null and variables @> '[{"type": "file"}]'`)
	if err != nil {
		return nil, err
	}
	type script struct {
		id   int64
		name string
		vars []scriptVar
	}
	var scripts []script
	for rows.Next() {
		var s script
		var raw []byte
		if rows.Scan(&s.id, &s.name, &raw) == nil && json.Unmarshal(raw, &s.vars) == nil {
			scripts = append(scripts, s)
		}
	}
	rows.Close()
	for _, s := range scripts {
		for _, v := range s.vars {
			if v.Type != "file" {
				continue
			}
			if fileVars[s.id] == nil {
				fileVars[s.id] = map[string]bool{}
			}
			fileVars[s.id][v.Name] = true
			if fid, err := strconv.ParseInt(strings.TrimSpace(v.Default), 10, 64); err == nil && fid > 0 {
				add(fid, libraryUse{Kind: "script", ID: s.id, Name: s.name, Detail: "default of " + v.Name})
			}
		}
	}
	valuesOf := func(scriptID int64, vars map[string]string) []int64 {
		var ids []int64
		for name := range fileVars[scriptID] {
			if fid, err := strconv.ParseInt(strings.TrimSpace(vars[name]), 10, 64); err == nil && fid > 0 {
				ids = append(ids, fid)
			}
		}
		return ids
	}
	// Policies.
	prow, err := m.a.DB.Query(ctx, `select id, name, config from policies`)
	if err != nil {
		return nil, err
	}
	for prow.Next() {
		var id int64
		var name string
		var raw []byte
		if prow.Scan(&id, &name, &raw) != nil {
			continue
		}
		var cfg struct {
			Files   []PolicyFile      `json:"files"`
			Scripts []ScheduledScript `json:"scripts"`
		}
		if json.Unmarshal(raw, &cfg) != nil {
			continue
		}
		for _, f := range cfg.Files {
			if f.FileID > 0 {
				add(f.FileID, libraryUse{Kind: "policy", ID: id, Name: name, Detail: "Files"})
			}
		}
		for _, s := range cfg.Scripts {
			for _, fid := range valuesOf(s.ScriptID, s.Variables) {
				add(fid, libraryUse{Kind: "policy", ID: id, Name: name, Detail: "scheduled script " + nonEmpty(s.Name, "")})
			}
		}
	}
	prow.Close()
	// Scheduled tasks.
	trow, err := m.a.DB.Query(ctx, `select id, name, script_id, variables from scheduled_tasks`)
	if err != nil {
		return nil, err
	}
	for trow.Next() {
		var id, scriptID int64
		var name string
		var raw []byte
		if trow.Scan(&id, &name, &scriptID, &raw) != nil {
			continue
		}
		var vars map[string]string
		_ = json.Unmarshal(raw, &vars)
		for _, fid := range valuesOf(scriptID, vars) {
			add(fid, libraryUse{Kind: "task", ID: id, Name: name})
		}
	}
	trow.Close()
	// Configurations: wallpaper parts.
	crow, err := m.a.DB.Query(ctx, `select c.id, c.name, p.settings::text from configuration_parts p join configurations c on c.id = p.configuration_id
		where p.type = 'wallpaper' union select c.id, c.name, p.settings::text from configuration_everyone_parts p
		join configurations c on c.id = p.configuration_id where p.type = 'wallpaper'`)
	if err != nil {
		return nil, err
	}
	for crow.Next() {
		var id int64
		var name, settings string
		if crow.Scan(&id, &name, &settings) != nil {
			continue
		}
		for _, f := range wallpaperFiles(decodeSettings([]byte(settings))) {
			detail := "desktop wallpaper"
			if f.Field == "lock_screen" {
				detail = "lock screen image"
			}
			add(f.FileID, libraryUse{Kind: "configuration", ID: id, Name: name, Detail: detail})
		}
	}
	crow.Close()
	for _, list := range out {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Kind != list[j].Kind {
				return list[i].Kind < list[j].Kind
			}
			return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
		})
	}
	return out, nil
}

// ---------------------------------------------------------------- create, change, delete

type libraryInput struct {
	UploadID       *string  `json:"upload_id"`
	Name           *string  `json:"name"`
	FileName       *string  `json:"file_name"`
	Description    *string  `json:"description"`
	AllClients     *bool    `json:"all_clients"`
	ClientIDs      *[]int64 `json:"client_ids"`
	Hidden         *bool    `json:"hidden"`
	Unpack         *string  `json:"unpack"`
	UnpackPath     *string  `json:"unpack_path"`
	Note           *string  `json:"note"`
	MakeCurrent    *bool    `json:"make_current"`
	ConfirmFlagged bool     `json:"confirm_flagged"`
}

// libraryState is a file's settings while a change is checked.
type libraryState struct {
	Name, FileName, Unpack  string
	Description, UnpackPath *string
	AllClients, Hidden      bool
	ClientIDs               []int64
}

// apply copies what the input sets onto s and checks the result. isZip/zipProblem describe the current version.
func (in *libraryInput) apply(s *libraryState) error {
	if in.Name != nil {
		s.Name = strings.TrimSpace(*in.Name)
	}
	if s.Name == "" {
		return httpx.BadRequest("name is required")
	}
	if len([]rune(s.Name)) > 200 {
		return httpx.BadRequest("the name is longer than 200 characters")
	}
	if in.FileName != nil {
		s.FileName = strings.TrimSpace(*in.FileName)
	}
	if why := checkLibraryFileName(s.FileName); why != "" {
		return httpx.BadRequest(why)
	}
	if in.Description != nil {
		d := strings.TrimSpace(*in.Description)
		s.Description = &d
		if d == "" {
			s.Description = nil
		}
	}
	if in.AllClients != nil {
		s.AllClients = *in.AllClients
	}
	if in.ClientIDs != nil {
		s.ClientIDs = slices.Compact(slices.Sorted(slices.Values(*in.ClientIDs)))
	}
	if s.AllClients {
		s.ClientIDs = nil
	} else if len(s.ClientIDs) == 0 {
		return httpx.BadRequest("choose the clients that get this file, or make it available to all clients")
	}
	if in.Hidden != nil {
		s.Hidden = *in.Hidden
	}
	if in.Unpack != nil {
		s.Unpack = *in.Unpack
	}
	switch s.Unpack {
	case "none", "library":
		s.UnpackPath = nil
	case "folder":
		if in.UnpackPath != nil {
			s.UnpackPath = in.UnpackPath
		}
		if s.UnpackPath == nil {
			return httpx.BadRequest("unpack_path is required to unpack into another folder")
		}
		p, err := normalizeDevicePath(*s.UnpackPath, "The folder to unpack into")
		if err != nil {
			return httpx.BadRequest(err.Error())
		}
		s.UnpackPath = &p
	default:
		return httpx.BadRequest("unpack must be none, library, or folder")
	}
	return nil
}

// checkUnpackPaths refuses a folder that is the same as, inside, or around another file's, or clashes with an IT folder.
func (m *module) checkUnpackPaths(ctx context.Context, id int64, path *string) error {
	if path == nil {
		return nil
	}
	if err := m.checkUnpackFolders(ctx, path, ""); err != nil {
		return err
	}
	rows, err := m.a.DB.Query(ctx, `select name, unpack_path from library_files where unpack_path is not null and id <> $1`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, other string
		if rows.Scan(&name, &other) != nil {
			continue
		}
		if samePathOrInside(*path, other) || samePathOrInside(other, *path) {
			return httpx.Conflict(fmt.Sprintf("%q is already unpacked into %s; two files cannot share a folder or nest", name, other))
		}
	}
	return rows.Err()
}

// checkFileNameFree refuses a name on devices another file uses (the unique index also does, but only after an upload
// is used up).
func (m *module) checkFileNameFree(ctx context.Context, id int64, name string) error {
	var taken bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from library_files where lower(file_name) = lower($1) and id <> $2)`, name, id).Scan(&taken); err != nil {
		return err
	}
	if taken {
		return httpx.Conflict(fmt.Sprintf("another library file already uses the name %q on devices", name))
	}
	return nil
}

func (m *module) checkClientsExist(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	var n int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from clients where id = any($1) and archived_at is null`, ids).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return httpx.BadRequest("client_ids names a client that does not exist or is archived")
	}
	return nil
}

// libraryWriteError turns a unique violation into a message.
func libraryWriteError(err error, fileName string) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		if strings.Contains(pg.ConstraintName, "unpack_path") {
			return httpx.Conflict("another library file is already unpacked into that folder")
		}
		return httpx.Conflict(fmt.Sprintf("another library file already uses the name %q on devices", fileName))
	}
	return err
}

func zipRefused(b *storedBlob) error {
	if !b.IsZip {
		return &httpx.Error{Status: http.StatusUnprocessableEntity, Code: "ZipRefused",
			Message: "this file is not a zip archive (or it is damaged), so devices cannot unpack it; keep it as it is instead"}
	}
	return &httpx.Error{Status: http.StatusUnprocessableEntity, Code: "ZipRefused", Message: "the archive cannot be unpacked on devices: " + b.Zip.Problem}
}

// POST /rmm/library
func (m *module) createLibraryFile(w http.ResponseWriter, r *http.Request) error {
	ctx, u := r.Context(), auth.From(r.Context())
	var in libraryInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.UploadID == nil {
		return httpx.BadRequest("upload_id is required")
	}
	// Settings are checked before the upload is consumed, so a mistake does not cost the upload.
	var name string
	if err := m.a.DB.QueryRow(ctx, `select name from library_uploads where id = $1::text::uuid and user_id = $2`, uuidOrZero(*in.UploadID), u.ID).Scan(&name); err != nil {
		return httpx.NotFound("upload")
	}
	st := libraryState{FileName: name, Unpack: "none"}
	if in.FileName == nil || strings.TrimSpace(*in.FileName) == "" {
		in.FileName = nil
	}
	if err := in.apply(&st); err != nil {
		return err
	}
	if err := m.checkClientsExist(ctx, st.ClientIDs); err != nil {
		return err
	}
	if err := m.checkUnpackPaths(ctx, 0, st.UnpackPath); err != nil {
		return err
	}
	if err := m.checkFileNameFree(ctx, 0, st.FileName); err != nil {
		return err
	}
	var id, vid int64
	var insertErr error
	b, err := m.finishUpload(ctx, *in.UploadID, u.ID, func(b *storedBlob) error {
		if st.Unpack != "none" && (!b.IsZip || b.Zip.Problem != "") {
			return zipRefused(b)
		}
		return m.checkFlagged(ctx, b.SHA256, in.ConfirmFlagged)
	}, func(b *storedBlob) error {
		insertErr = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `insert into library_files(name, file_name, description, all_clients, hidden, unpack, unpack_path, created_by, updated_by)
				values($1, $2, $3, $4, $5, $6, $7, $8, $8) returning id`, st.Name, st.FileName, st.Description, st.AllClients, st.Hidden,
				st.Unpack, st.UnpackPath, u.ID).Scan(&id); err != nil {
				return err
			}
			if err := insertVersion(ctx, tx, id, 1, b, in.Note, u.ID, &vid); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update library_files set current_version_id = $2 where id = $1`, id, vid); err != nil {
				return err
			}
			return setLibraryClients(ctx, tx, id, st.ClientIDs)
		})
		return insertErr
	})
	if insertErr != nil {
		return libraryWriteError(insertErr, st.FileName)
	}
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "library_file", id, auditClient(st), fmt.Sprintf("Added %s to the file library as %s (%s, SHA-256 %s), available to %s%s",
		st.Name, st.FileName, fmtBytes(b.Size), b.SHA256, m.describeScope(ctx, st.AllClients, st.ClientIDs),
		map[bool]string{true: ", although VirusTotal flags it", false: ""}[in.ConfirmFlagged]))
	m.lookupLibraryVersion(b.SHA256)
	row, err := m.libraryRow(ctx, id, true)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

func uuidOrZero(s string) string {
	if uuidRE.MatchString(s) {
		return s
	}
	return "00000000-0000-4000-8000-000000000000"
}

func insertVersion(ctx context.Context, tx pgx.Tx, fileID int64, version int, b *storedBlob, note *string, userID int64, id *int64) error {
	var zipProblem *string
	var entries *int
	var unpacked *int64
	if b.IsZip {
		if b.Zip.Problem != "" {
			zipProblem = &b.Zip.Problem
		}
		entries, unpacked = &b.Zip.Entries, &b.Zip.Unpacked
	}
	var n *string
	if note != nil && strings.TrimSpace(*note) != "" {
		t := strings.TrimSpace(*note)
		n = &t
	}
	return tx.QueryRow(ctx, `insert into library_versions(file_id, version, sha256, size, original_name, note, is_zip, zip_problem, zip_entries,
			zip_unpacked, uploaded_by)
		values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) returning id`, fileID, version, b.SHA256, b.Size, b.Name, n, b.IsZip, zipProblem,
		entries, unpacked, userID).Scan(id)
}

func setLibraryClients(ctx context.Context, tx pgx.Tx, id int64, clients []int64) error {
	if _, err := tx.Exec(ctx, `delete from library_file_clients where file_id = $1`, id); err != nil {
		return err
	}
	if len(clients) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `insert into library_file_clients(file_id, client_id) select $1, unnest($2::bigint[])`, id, clients)
	return err
}

// auditClient is the client an audit record belongs to: the one client of a file available to one client only.
func auditClient(s libraryState) int64 {
	if !s.AllClients && len(s.ClientIDs) == 1 {
		return s.ClientIDs[0]
	}
	return 0
}

// describeScope names who gets a file: "all clients" or the clients' names.
func (m *module) describeScope(ctx context.Context, all bool, ids []int64) string {
	if all {
		return "all clients"
	}
	var names []string
	rows, err := m.a.DB.Query(ctx, `select name from clients where id = any($1) order by lower(name)`, ids)
	if err == nil {
		for rows.Next() {
			var n string
			if rows.Scan(&n) == nil {
				names = append(names, n)
			}
		}
		rows.Close()
	}
	if len(names) == 0 {
		return "no client"
	}
	return strings.Join(names, ", ")
}

// loadLibraryState reads a file's settings, with the current version's archive facts.
func (m *module) loadLibraryState(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id int64, lock bool) (*libraryState, bool, string, error) {
	s := &libraryState{}
	var isZip bool
	var zipProblem *string
	sql := `select f.name, f.file_name, f.description, f.all_clients, f.hidden, f.unpack, f.unpack_path,
		coalesce(v.is_zip, false), v.zip_problem,
		coalesce((select array_agg(client_id order by client_id) from library_file_clients where file_id = f.id), '{}')
		from library_files f left join library_versions v on v.id = f.current_version_id where f.id = $1`
	if lock {
		sql += " for update of f"
	}
	err := q.QueryRow(ctx, sql, id).Scan(&s.Name, &s.FileName, &s.Description, &s.AllClients, &s.Hidden, &s.Unpack, &s.UnpackPath,
		&isZip, &zipProblem, &s.ClientIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, "", httpx.NotFound("library file")
	}
	return s, isZip, deref(zipProblem), err
}

// PATCH /rmm/library/{id}
func (m *module) updateLibraryFile(w http.ResponseWriter, r *http.Request) error {
	ctx, u := r.Context(), auth.From(r.Context())
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in libraryInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	var before, after libraryState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		s, isZip, zipProblem, err := m.loadLibraryState(ctx, tx, id, true)
		if err != nil {
			return err
		}
		before = *s
		before.ClientIDs = slices.Clone(s.ClientIDs)
		if err := in.apply(s); err != nil {
			return err
		}
		if s.Unpack != "none" && before.Unpack == "none" && (!isZip || zipProblem != "") {
			return zipRefused(&storedBlob{IsZip: isZip, Zip: zipFacts{Problem: zipProblem}})
		}
		if err := m.checkClientsExist(ctx, s.ClientIDs); err != nil {
			return err
		}
		if err := m.checkUnpackPaths(ctx, id, s.UnpackPath); err != nil {
			return err
		}
		after = *s
		if _, err := tx.Exec(ctx, `update library_files set name = $2, file_name = $3, description = $4, all_clients = $5, hidden = $6,
				unpack = $7, unpack_path = $8, updated_by = $9, updated_at = now() where id = $1`,
			id, s.Name, s.FileName, s.Description, s.AllClients, s.Hidden, s.Unpack, s.UnpackPath, u.ID); err != nil {
			return libraryWriteError(err, s.FileName)
		}
		return setLibraryClients(ctx, tx, id, s.ClientIDs)
	})
	if err != nil {
		return err
	}
	if changes := m.describeLibraryChanges(ctx, before, after); changes != "" {
		m.a.Audit(r, "update", "library_file", id, auditClient(after), after.Name+": "+changes)
	}
	m.policies.clear() // configurations fill in wallpaper files from the library
	m.refreshPolicies()
	row, err := m.libraryRow(ctx, id, true)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

func (m *module) describeLibraryChanges(ctx context.Context, a, b libraryState) string {
	var out []string
	if a.Name != b.Name {
		out = append(out, fmt.Sprintf("name %q to %q", a.Name, b.Name))
	}
	if a.FileName != b.FileName {
		out = append(out, fmt.Sprintf("name on devices %s to %s", a.FileName, b.FileName))
	}
	if deref(a.Description) != deref(b.Description) {
		out = append(out, "description")
	}
	if a.AllClients != b.AllClients || !slices.Equal(a.ClientIDs, b.ClientIDs) {
		out = append(out, fmt.Sprintf("available to %s (was %s)", m.describeScope(ctx, b.AllClients, b.ClientIDs), m.describeScope(ctx, a.AllClients, a.ClientIDs)))
	}
	if a.Hidden != b.Hidden {
		out = append(out, map[bool]string{true: "hidden from users", false: "readable by users"}[b.Hidden])
	}
	if a.Unpack != b.Unpack || deref(a.UnpackPath) != deref(b.UnpackPath) {
		out = append(out, "on devices: "+describeUnpack(b))
	}
	return strings.Join(out, "; ")
}

func describeUnpack(s libraryState) string {
	switch s.Unpack {
	case "library":
		return "unpacked into the library"
	case "folder":
		return "unpacked into " + deref(s.UnpackPath)
	}
	return "kept as a file"
}

// DELETE /rmm/library/{id}
func (m *module) deleteLibraryFile(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	s, _, _, err := m.loadLibraryState(ctx, m.a.DB, id, false)
	if err != nil {
		return err
	}
	uses, err := m.libraryUses(ctx)
	if err != nil {
		return err
	}
	if used := uses[id]; len(used) > 0 {
		return &httpx.Error{Status: http.StatusConflict, Code: "InUse",
			Message: fmt.Sprintf("%s is still used by %d policies, scripts, scheduled tasks, or configurations; remove it from them first", s.Name, len(used)),
			Fields:  map[string]any{"used_by": used}}
	}
	libMu.Lock()
	rows, err := m.a.QueryMaps(ctx, `delete from library_versions where file_id = $1 returning sha256`, id)
	if err == nil {
		_, err = m.a.DB.Exec(ctx, `delete from library_files where id = $1`, id)
	}
	if err == nil {
		for _, row := range rows {
			if sum, ok := row["sha256"].(string); ok {
				m.dropBlobIfUnusedLocked(ctx, sum)
			}
		}
	}
	libMu.Unlock()
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "library_file", id, auditClient(*s), "Deleted "+s.Name+" ("+s.FileName+") from the file library")
	m.policies.clear() // configurations fill in wallpaper files from the library
	m.refreshPolicies()
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// ---------------------------------------------------------------- versions

func (m *module) versionOf(ctx context.Context, fileID, versionID int64) (map[string]any, error) {
	v, err := m.a.QueryMap(ctx, libVersionSelect+` where v.id = $1 and v.file_id = $2`, versionID, fileID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("version")
	}
	return v, err
}

// POST /rmm/library/{id}/versions
func (m *module) addLibraryVersion(w http.ResponseWriter, r *http.Request) error {
	ctx, u := r.Context(), auth.From(r.Context())
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in libraryInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.UploadID == nil {
		return httpx.BadRequest("upload_id is required")
	}
	s, _, _, err := m.loadLibraryState(ctx, m.a.DB, id, false)
	if err != nil {
		return err
	}
	makeCurrent := in.MakeCurrent == nil || *in.MakeCurrent
	var vid int64
	var version int
	b, err := m.finishUpload(ctx, *in.UploadID, u.ID, func(b *storedBlob) error {
		if s.Unpack != "none" && (!b.IsZip || b.Zip.Problem != "") {
			return zipRefused(b)
		}
		if !makeCurrent {
			return nil // devices do not get it until it is made current, which checks again
		}
		return m.checkFlagged(ctx, b.SHA256, in.ConfirmFlagged)
	}, func(b *storedBlob) error {
		return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `select 1 from library_files where id = $1 for update`, id); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `select coalesce(max(version), 0) + 1 from library_versions where file_id = $1`, id).Scan(&version); err != nil {
				return err
			}
			if err := insertVersion(ctx, tx, id, version, b, in.Note, u.ID, &vid); err != nil {
				return err
			}
			sql := `update library_files set updated_by = $2, updated_at = now() where id = $1`
			if makeCurrent {
				sql = `update library_files set current_version_id = $3, updated_by = $2, updated_at = now() where id = $1`
				_, err := tx.Exec(ctx, sql, id, u.ID, vid)
				return err
			}
			_, err := tx.Exec(ctx, sql, id, u.ID)
			return err
		})
	})
	if err != nil {
		return err
	}
	summary := fmt.Sprintf("Uploaded version %d of %s (%s, SHA-256 %s)", version, s.Name, fmtBytes(b.Size), b.SHA256)
	if makeCurrent {
		summary += "; devices get it now"
		if in.ConfirmFlagged {
			summary += ", although VirusTotal flags it"
		}
	}
	m.a.Audit(r, "upload_version", "library_file", id, auditClient(*s), summary)
	m.pruneLibraryVersions(ctx, id)
	if makeCurrent {
		m.policies.clear() // configurations fill in wallpaper files from the library
		m.refreshPolicies()
	}
	m.lookupLibraryVersion(b.SHA256)
	v, err := m.versionOf(ctx, id, vid)
	if err != nil {
		return err
	}
	var cur int64
	_ = m.a.DB.QueryRow(ctx, `select coalesce(current_version_id, 0) from library_files where id = $1`, id).Scan(&cur)
	m.shapeLibraryVersion(ctx, v, cur, jit.ReputationOn(ctx, m.a))
	httpx.JSON(w, http.StatusCreated, v)
	return nil
}

// POST /rmm/library/{id}/versions/{vid}/current {confirm_flagged?}
func (m *module) makeLibraryVersionCurrent(w http.ResponseWriter, r *http.Request) error {
	ctx, u := r.Context(), auth.From(r.Context())
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	vid, err := httpx.ID(r, "vid")
	if err != nil {
		return err
	}
	var in struct {
		ConfirmFlagged bool `json:"confirm_flagged"`
	}
	if err := decodeOptional(r, &in); err != nil {
		return err
	}
	s, _, _, err := m.loadLibraryState(ctx, m.a.DB, id, false)
	if err != nil {
		return err
	}
	v, err := m.versionOf(ctx, id, vid)
	if err != nil {
		return err
	}
	sum, _ := v["sha256"].(string)
	if s.Unpack != "none" && (v["is_zip"] != true || v["zip_problem"] != nil) {
		return zipRefused(&storedBlob{IsZip: v["is_zip"] == true, Zip: zipFacts{Problem: fmt.Sprint(v["zip_problem"])}})
	}
	if err := m.checkFlagged(ctx, sum, in.ConfirmFlagged); err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `update library_files set current_version_id = $2, updated_by = $3, updated_at = now() where id = $1`, id, vid, u.ID); err != nil {
		return err
	}
	m.a.Audit(r, "make_current", "library_file", id, auditClient(*s), fmt.Sprintf("Made version %v of %s current (SHA-256 %s)%s", v["version"], s.Name, sum,
		map[bool]string{true: ", although VirusTotal flags it", false: ""}[in.ConfirmFlagged]))
	m.policies.clear() // configurations fill in wallpaper files from the library
	m.refreshPolicies()
	row, err := m.libraryRow(ctx, id, true)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// versionInUse reports whether a queued or running job names a version.
func (m *module) versionInUse(ctx context.Context, vid int64) bool {
	var used bool
	_ = m.a.DB.QueryRow(ctx, `select exists(select 1 from jobs where status in ('queued', 'sent', 'running')
		and kind in ('script', 'library_fetch') and payload -> 'files' @> jsonb_build_array(jsonb_build_object('version_id', $1::bigint)))`, vid).Scan(&used)
	return used
}

// DELETE /rmm/library/{id}/versions/{vid}
func (m *module) deleteLibraryVersion(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	vid, err := httpx.ID(r, "vid")
	if err != nil {
		return err
	}
	s, _, _, err := m.loadLibraryState(ctx, m.a.DB, id, false)
	if err != nil {
		return err
	}
	v, err := m.versionOf(ctx, id, vid)
	if err != nil {
		return err
	}
	var cur int64
	_ = m.a.DB.QueryRow(ctx, `select coalesce(current_version_id, 0) from library_files where id = $1`, id).Scan(&cur)
	if cur == vid {
		return httpx.Conflict("the current version cannot be deleted; make another version current first")
	}
	if m.versionInUse(ctx, vid) {
		return httpx.Conflict("a queued or running job still uses this version; try again when it has finished")
	}
	sum, _ := v["sha256"].(string)
	libMu.Lock()
	_, err = m.a.DB.Exec(ctx, `delete from library_versions where id = $1`, vid)
	if err == nil {
		m.dropBlobIfUnusedLocked(ctx, sum)
	}
	libMu.Unlock()
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete_version", "library_file", id, auditClient(*s), fmt.Sprintf("Deleted version %v of %s (SHA-256 %s)", v["version"], s.Name, sum))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// pruneLibraryVersions keeps the newest libraryKeepRecent versions of a file, the current one, and any a job still
// needs; the rest are deleted.
func (m *module) pruneLibraryVersions(ctx context.Context, id int64) {
	rows, err := m.a.DB.Query(ctx, `select v.id, v.sha256 from library_versions v join library_files f on f.id = v.file_id
		where v.file_id = $1 and v.id is distinct from f.current_version_id order by v.version desc offset $2`, id, libraryKeepRecent-1)
	if err != nil {
		return
	}
	type old struct {
		id  int64
		sum string
	}
	var list []old
	for rows.Next() {
		var o old
		if rows.Scan(&o.id, &o.sum) == nil {
			list = append(list, o)
		}
	}
	rows.Close()
	for _, o := range list {
		if m.versionInUse(ctx, o.id) {
			continue
		}
		libMu.Lock()
		if _, err := m.a.DB.Exec(ctx, `delete from library_versions where id = $1`, o.id); err == nil {
			m.dropBlobIfUnusedLocked(ctx, o.sum)
		}
		libMu.Unlock()
	}
}

// GET /rmm/library/{id}/versions/{vid}/download
func (m *module) downloadLibraryVersion(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	vid, err := httpx.ID(r, "vid")
	if err != nil {
		return err
	}
	if err := m.libraryVisible(r, id); err != nil {
		return err
	}
	s, _, _, err := m.loadLibraryState(ctx, m.a.DB, id, false)
	if err != nil {
		return err
	}
	v, err := m.versionOf(ctx, id, vid)
	if err != nil {
		return err
	}
	sum, _ := v["sha256"].(string)
	path, err := m.libraryBlob(sum)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		slog.Error("library: stored file missing", "file_id", id, "version_id", vid, "sha256", sum, "err", err)
		return httpx.NotFound("the version's content")
	}
	defer f.Close()
	name := s.FileName
	if v["is_zip"] == true && !strings.HasSuffix(strings.ToLower(name), ".zip") {
		name += ".zip"
	}
	m.a.Audit(r, "download", "library_file", id, auditClient(*s), fmt.Sprintf("Downloaded version %v of %s (SHA-256 %s)", v["version"], s.Name, sum))
	hd := w.Header()
	hd.Set("Content-Type", "application/octet-stream")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	hd.Set("Cache-Control", "private, no-store")
	hd.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(name, `"`, "")))
	hd.Set("X-Kajigger-SHA256", sum)
	created, _ := v["created_at"].(time.Time)
	http.ServeContent(w, r, "", created, f)
	return nil
}

// GET /rmm/library/{id}/versions/{vid}/entries
func (m *module) libraryVersionEntries(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	vid, err := httpx.ID(r, "vid")
	if err != nil {
		return err
	}
	if err := m.libraryVisible(r, id); err != nil {
		return err
	}
	v, err := m.versionOf(r.Context(), id, vid)
	if err != nil {
		return err
	}
	if v["is_zip"] != true {
		return httpx.BadRequest("this version is not a zip archive")
	}
	path, err := m.libraryBlob(v["sha256"].(string))
	if err != nil {
		return err
	}
	items, total, err := zipListing(path, httpx.QInt(r, "offset", 0, 0, 1<<30), httpx.QInt(r, "limit", 200, 1, 1000))
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(total)})
	return nil
}

// POST /rmm/library/{id}/versions/{vid}/virustotal
func (m *module) libraryVersionVirusTotal(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	vid, err := httpx.ID(r, "vid")
	if err != nil {
		return err
	}
	if err := m.libraryVisible(r, id); err != nil {
		return err
	}
	v, err := m.versionOf(ctx, id, vid)
	if err != nil {
		return err
	}
	if !jit.ReputationOn(ctx, m.a) {
		return httpx.Conflict("VirusTotal lookups are off; add a key under Administration › Settings › VirusTotal")
	}
	rep := jit.HashReputation(ctx, m.a, v["sha256"].(string), true, auth.From(ctx).ID)
	httpx.OK(w, reputationJSON(rep))
	return nil
}

// lookupLibraryVersion asks VirusTotal about a new version in the background (the hash only), so the file page has
// the answer when it is next opened.
func (m *module) lookupLibraryVersion(sum string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if jit.ReputationOn(ctx, m.a) {
			jit.HashReputation(ctx, m.a, sum, false, 0)
		}
	}()
}
