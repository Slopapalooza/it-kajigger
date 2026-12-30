package psa

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Uploaded files. Content is stored once per SHA-256 under DATA_DIR/files/<first 2 hex>/<sha256>; the files
// table maps any number of rows (names, owners) onto a blob. Client-supplied names never touch the file system.

const maxUploadBytes = 50 << 20

var errTooLarge = &httpx.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large", Message: "the file exceeds the 50 MiB upload limit"}

// fileMu serializes "store blob + insert row" against "delete row + remove blob", so a blob is never removed
// while an upload of the same content is about to reference it.
var fileMu sync.Mutex

func (m *module) fileRoutes(r chi.Router) {
	r.Get("/", httpx.H(m.listFiles))
	r.Post("/", httpx.H(m.uploadFile))
	r.Get("/{id}", httpx.H(m.getFile))
	r.Get("/{id}/download", httpx.H(m.downloadFile))
	r.Patch("/{id}", httpx.H(m.updateFile))
	r.Delete("/{id}", httpx.H(m.deleteFile))
}

// ---------------------------------------------------------------- blob storage

var sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func blobPath(a *app.App, sha string) (string, error) {
	if !sha256RE.MatchString(sha) {
		return "", errors.New("psa: invalid blob digest")
	}
	return filepath.Join(a.Cfg.DataDir, "files", sha[:2], sha), nil
}

// OpenBlob opens the stored content of a file by its SHA-256.
func OpenBlob(a *app.App, sha string) (*os.File, error) {
	path, err := blobPath(a, sha)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

// spooledBlob is upload content written to a temporary file, hashed on the way through.
type spooledBlob struct {
	tmp  string
	sha  string
	size int64
	head []byte // first 512 bytes, for content sniffing
}

func (b *spooledBlob) discard() { _ = os.Remove(b.tmp) }

type headWriter struct{ buf []byte }

func (h *headWriter) Write(p []byte) (int, error) {
	if room := 512 - len(h.buf); room > 0 {
		h.buf = append(h.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// spoolBlob copies src into a temporary file. With limit > 0, content longer than limit fails with errTooLarge.
func spoolBlob(a *app.App, src io.Reader, limit int64) (*spooledBlob, error) {
	dir := filepath.Join(a.Cfg.DataDir, "files", "tmp")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "upload-*")
	if err != nil {
		return nil, err
	}
	b := &spooledBlob{tmp: f.Name()}
	if limit > 0 {
		src = io.LimitReader(src, limit+1)
	}
	hash, head := sha256.New(), &headWriter{}
	n, err := io.Copy(io.MultiWriter(f, hash, head), src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && limit > 0 && n > limit {
		err = errTooLarge
	}
	if err != nil {
		b.discard()
		return nil, err
	}
	b.sha, b.size, b.head = hex.EncodeToString(hash.Sum(nil)), n, head.buf
	return b, nil
}

type fileMeta struct {
	clientID, folderID, entityID, uploadedBy *int64
	entityType, description                  *string
	name, mime                               string
	internal                                 bool // a ticket attachment only technicians see (not in the client portal)
}

// storeFile moves a spooled blob to its content-addressed path (unless that content is already stored) and
// inserts the files row. The spooled file is consumed either way.
func storeFile(ctx context.Context, a *app.App, b *spooledBlob, meta fileMeta) (int64, error) {
	defer b.discard()
	final, err := blobPath(a, b.sha)
	if err != nil {
		return 0, err
	}
	fileMu.Lock()
	defer fileMu.Unlock()
	if _, err := os.Stat(final); err != nil {
		if err := os.MkdirAll(filepath.Dir(final), 0o750); err != nil {
			return 0, err
		}
		if err := os.Rename(b.tmp, final); err != nil {
			return 0, err
		}
	}
	var id int64
	err = a.DB.QueryRow(ctx, `insert into files(client_id, folder_id, entity_type, entity_id, name, mime, size, sha256, storage_key, description, uploaded_by, internal)
		values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) returning id`,
		meta.clientID, meta.folderID, meta.entityType, meta.entityID, meta.name, meta.mime, b.size, b.sha, b.sha[:2]+"/"+b.sha,
		meta.description, meta.uploadedBy, meta.internal).Scan(&id)
	if err != nil {
		removeBlobIfUnused(ctx, a, b.sha)
	}
	return id, err
}

// removeBlobIfUnused deletes a blob no files row points at. The caller holds fileMu.
func removeBlobIfUnused(ctx context.Context, a *app.App, sha string) {
	var used bool
	if err := a.DB.QueryRow(ctx, `select exists(select 1 from files where sha256 = $1)`, sha).Scan(&used); err != nil || used {
		return
	}
	if path, err := blobPath(a, sha); err == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			slog.Warn("remove file blob", "sha256", sha, "err", err)
		}
	}
}

// deleteFilesWhere removes the matching rows and every blob that no other row shares. cond is a constant.
func (m *module) deleteFilesWhere(ctx context.Context, cond string, args ...any) error {
	fileMu.Lock()
	defer fileMu.Unlock()
	rows, err := m.a.QueryMaps(ctx, "delete from files where "+cond+" returning sha256", args...)
	if err != nil {
		return err
	}
	for _, row := range rows {
		if sha, ok := row["sha256"].(string); ok {
			removeBlobIfUnused(ctx, m.a, sha)
		}
	}
	return nil
}

// cleanFileName reduces a client-supplied name to a display name: no directories, no control characters.
func cleanFileName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"|?*`, r) {
			return -1
		}
		return r
	}, name)
	name = strings.TrimRight(strings.TrimSpace(name), ". ")
	if r := []rune(name); len(r) > 200 {
		name = string(r[len(r)-200:]) // keep the end, which carries the extension
	}
	if name == "" {
		return "file"
	}
	return name
}

func baseType(contentType string) string {
	base, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(base))
}

// detectMime sniffs the content; when that only says "some bytes" or "some text", the extension decides.
func detectMime(head []byte, name string) string {
	sniffed := baseType(http.DetectContentType(head))
	switch sniffed {
	case "application/octet-stream", "text/plain", "application/zip":
		if byExt := baseType(mime.TypeByExtension(strings.ToLower(filepath.Ext(name)))); byExt != "" {
			return byExt
		}
	}
	return sniffed
}

// ---------------------------------------------------------------- list, get

const fileCols = `select t.id, t.client_id, t.folder_id, t.entity_type, t.entity_id, t.name, t.mime, t.size, t.sha256,
	t.description, t.uploaded_by, t.internal, t.created_at, c.name as client_name, fo.name as folder_name, u.name as uploaded_by_name`

const fileFrom = ` from files t
	left join clients c on c.id = t.client_id
	left join folders fo on fo.id = t.folder_id
	left join users u on u.id = t.uploaded_by`

var fileSorts = map[string]string{
	"id": "t.id", "name": "lower(t.name)", "size": "t.size", "mime": "t.mime", "created_at": "t.created_at",
	"client_name": "c.name", "uploaded_by_name": "u.name",
}

var entityTypeRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

func (m *module) listFiles(w http.ResponseWriter, r *http.Request) error {
	q, f := r.URL.Query(), &filter{}
	if err := f.ids(r, "client_id", "t.client_id", "entity_id", "t.entity_id"); err != nil {
		return err
	}
	if q.Get("folder_id") == "none" {
		f.raw("t.folder_id is null")
	} else if err := f.ids(r, "folder_id", "t.folder_id"); err != nil {
		return err
	}
	switch et := q.Get("entity_type"); {
	case et == "none":
		f.raw("t.entity_type is null")
	case et != "":
		f.add("t.entity_type = ?", et)
	case q.Get("entity_id") != "":
		return httpx.BadRequest("entity_id requires entity_type")
	}
	f.search(r, "t.name", "t.description")
	f.access(r, "t.client_id", true)
	if access.Limited(r) {
		f.raw("not (t.client_id is null and t.entity_type in ('ticket', 'purchase'))") // see fileAllowed
	}
	// Each kind of file follows its own permission (filePerm): the route lets in either documentation or tickets.
	u := auth.From(r.Context())
	if u == nil || !u.Can("billing.view") {
		f.raw("t.entity_type is distinct from 'purchase'")
	}
	if u == nil || !u.Can("tickets.view") {
		f.raw("t.entity_type is distinct from 'ticket'")
	}
	if u == nil || !u.Can("docs.view") {
		f.raw("t.entity_type in ('ticket', 'purchase')")
	}
	list, err := m.page(r, fileCols, fileFrom, f, orderBy(r, fileSorts, "t.created_at desc, t.id desc"))
	if err != nil {
		return err
	}
	httpx.OK(w, list)
	return nil
}

// fileAllowed adds what the client check on a file's own client_id cannot see. A file of a ticket or purchase that has
// no client is not a general file: technicians limited to selected clients may not reach it (they cannot open its
// ticket or purchase either). Each kind of file needs its own permission (filePerm). write asks for the edit
// permission instead of view.
func (m *module) fileAllowed(r *http.Request, id int64, write bool) error {
	var clientID *int64
	var entityType *string
	err := m.a.DB.QueryRow(r.Context(), `select client_id, entity_type from files where id = $1`, id).Scan(&clientID, &entityType)
	if err != nil {
		return notFound(err, "file")
	}
	if entityType != nil && clientID == nil && parentScopedFile[*entityType] && access.Limited(r) {
		return httpx.Forbidden("you do not have access to this client")
	}
	return filePermAllowed(r, entityType, write)
}

// filePerm is the permission a file needs: a ticket's attachments follow tickets, purchase receipts billing, and every
// other file (general files, folders, knowledge base articles) documentation. The /files routes let in technicians
// with either documentation or tickets; this decides per file.
func filePerm(entityType *string, write bool) (perm, what string) {
	kind := ""
	if entityType != nil {
		kind = *entityType
	}
	switch kind {
	case "ticket":
		perm, what = "tickets", "ticket attachments need ticket access"
	case "purchase":
		perm, what = "billing", "purchase receipts need billing access"
	default:
		perm, what = "docs", "documentation files need documentation access"
	}
	if write {
		return perm + ".edit", what
	}
	return perm + ".view", what
}

func filePermAllowed(r *http.Request, entityType *string, write bool) error {
	perm, what := filePerm(entityType, write)
	if u := auth.From(r.Context()); u == nil || !u.Can(perm) {
		return httpx.Forbidden(what)
	}
	return nil
}

// parentScopedFile lists the records whose files follow the record's client, so a file without a client is not general.
var parentScopedFile = map[string]bool{"ticket": true, "purchase": true}

func (m *module) fileRow(ctx context.Context, id int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, fileCols+fileFrom+" where t.id = $1", id)
	return row, notFound(err, "file")
}

func (m *module) getFile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.fileAllowed(r, id, false); err != nil {
		return err
	}
	row, err := m.fileRow(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- upload

func (m *module) uploadFile(w http.ResponseWriter, r *http.Request) error {
	ctx, u := r.Context(), auth.From(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes+1<<20) // the file cap plus room for the form fields
	mr, err := r.MultipartReader()
	if err != nil {
		return httpx.BadRequest(`expected a multipart/form-data upload with a "file" part`)
	}
	form := map[string]string{}
	var blob *spooledBlob
	var name string
	defer func() {
		if blob != nil {
			blob.discard()
		}
	}()
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return uploadError(err)
		}
		if part.FormName() == "file" {
			if blob != nil {
				return httpx.BadRequest("upload one file per request")
			}
			name = part.FileName()
			if blob, err = spoolBlob(m.a, part, maxUploadBytes); err != nil {
				return uploadError(err)
			}
			continue
		}
		value, err := io.ReadAll(io.LimitReader(part, 64<<10))
		if err != nil {
			return uploadError(err)
		}
		form[part.FormName()] = strings.TrimSpace(string(value))
	}
	if blob == nil {
		return httpx.BadRequest(`a "file" part is required`)
	}
	if blob.size == 0 {
		return httpx.BadRequest("the file is empty")
	}

	meta := fileMeta{name: cleanFileName(name), uploadedBy: &u.ID}
	meta.mime = detectMime(blob.head, meta.name)
	for key, dst := range map[string]**int64{"client_id": &meta.clientID, "folder_id": &meta.folderID, "entity_id": &meta.entityID} {
		if form[key] == "" {
			continue
		}
		n, err := strconv.ParseInt(form[key], 10, 64)
		if err != nil || n <= 0 {
			return httpx.BadRequest(key + " must be a positive whole number")
		}
		*dst = &n
	}
	if v := form["entity_type"]; v != "" {
		meta.entityType = &v
	}
	if v := form["description"]; v != "" {
		meta.description = &v
	}
	if v := form["internal"]; v != "" {
		internal, err := strconv.ParseBool(v)
		if err != nil {
			return httpx.BadRequest("internal must be true or false")
		}
		if internal && (meta.entityType == nil || *meta.entityType != "ticket") {
			return httpx.BadRequest("only ticket attachments can be internal")
		}
		meta.internal = internal
	}
	if err := m.checkFileLinks(ctx, &meta); err != nil {
		return err
	}
	// A file without a client (a general file, or one of a global article, which every client's portal may show)
	// belongs to every client: technicians limited to some clients may read those but not add them.
	if err := access.Allowed(r, meta.clientID, false); err != nil {
		return err
	}
	if meta.entityType != nil && meta.clientID == nil && parentScopedFile[*meta.entityType] && access.Limited(r) {
		return httpx.Forbidden("you do not have access to this client") // see fileAllowed
	}
	if err := filePermAllowed(r, meta.entityType, true); err != nil {
		return err
	}
	spooled := blob
	blob = nil // storeFile consumes it
	id, err := storeFile(ctx, m.a, spooled, meta)
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "file", id, deref(meta.clientID), meta.name)
	row, err := m.fileRow(ctx, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

func uploadError(err error) error {
	var tooLarge *http.MaxBytesError
	var he *httpx.Error
	switch {
	case errors.As(err, &tooLarge):
		return errTooLarge
	case errors.As(err, &he):
		return he
	}
	return httpx.BadRequest("could not read the upload: " + err.Error())
}

// Records files can be attached to, with their tables (constant SQL) and when they no longer take files.
var fileEntityTables = map[string]string{"ticket": "tickets", "document": "documents", "purchase": "purchases"}
var fileEntityClosed = map[string]string{"ticket": "status = 'closed'", "document": "false", "purchase": "false"}

// fileOfClosedTicket refuses changing an attachment of a closed ticket, which is read-only.
func fileOfClosedTicket(ctx context.Context, db dbtx, fileID int64) error {
	var closed bool
	err := db.QueryRow(ctx, `select exists (select 1 from files f join tickets t on t.id = f.entity_id
		where f.id = $1 and f.entity_type = 'ticket' and t.status = 'closed')`, fileID).Scan(&closed)
	if err == nil && closed {
		return errTicketClosed
	}
	return err
}

// checkFileLinks validates the client, folder, and entity a new file points at, and fills in the client from
// the folder or ticket when the request left it out.
func (m *module) checkFileLinks(ctx context.Context, meta *fileMeta) error {
	if (meta.entityType == nil) != (meta.entityID == nil) {
		return httpx.BadRequest("entity_type and entity_id must be sent together")
	}
	if meta.entityType != nil {
		if _, known := fileEntityTables[*meta.entityType]; !known {
			// An unknown type would get no owner check and no client, and so be visible to everyone.
			return httpx.BadRequest("entity_type must be ticket, document, or purchase")
		}
	}
	if meta.clientID != nil {
		if err := clientExists(ctx, m.a.DB, *meta.clientID); err != nil {
			return err
		}
	}
	if meta.entityType != nil {
		table, known := fileEntityTables[*meta.entityType]
		if known {
			var owner *int64
			var closed bool
			err := m.a.DB.QueryRow(ctx, `select client_id, `+fileEntityClosed[*meta.entityType]+` from `+table+` where id = $1`, *meta.entityID).
				Scan(&owner, &closed)
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.BadRequest("entity_id does not refer to an existing " + *meta.entityType)
			}
			if err != nil {
				return err
			}
			if closed {
				return errTicketClosed
			}
			// A file takes its record's client. A general article's files stay general, since every client's
			// portal may show them.
			if meta.clientID == nil {
				meta.clientID = owner
			} else if !sameID(meta.clientID, owner) {
				return httpx.BadRequest("client_id does not match the " + *meta.entityType + "'s client")
			}
		}
	}
	return m.checkFileFolder(ctx, meta.folderID, &meta.clientID, true)
}

// checkFileFolder verifies a folder can hold the file. With adopt, a file without a client takes the folder's.
func (m *module) checkFileFolder(ctx context.Context, folderID *int64, clientID **int64, adopt bool) error {
	if folderID == nil {
		return nil
	}
	var kind string
	var folderClient *int64
	err := m.a.DB.QueryRow(ctx, `select kind, client_id from folders where id = $1`, *folderID).Scan(&kind, &folderClient)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.BadRequest("folder_id does not exist")
	}
	if err != nil {
		return err
	}
	if kind != "file" {
		return httpx.BadRequest("folder_id must refer to a file folder, not a document folder")
	}
	if *clientID == nil && adopt {
		*clientID = folderClient
	}
	if !sameID(*clientID, folderClient) {
		return httpx.BadRequest("folder_id belongs to a different client")
	}
	return nil
}

// ---------------------------------------------------------------- download

// Only these sniffed types are shown in the browser; everything else downloads. HTML and SVG can run script in
// the application's origin, so they are never inline, whatever the content looks like.
var inlineTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true, "application/pdf": true, "text/plain": true,
}

var activeExtensions = map[string]bool{
	".html": true, ".htm": true, ".xhtml": true, ".xht": true, ".shtml": true, ".svg": true, ".svgz": true, ".xml": true,
	".xsl": true, ".xslt": true, ".js": true, ".mjs": true, ".css": true, ".hta": true, ".mht": true, ".mhtml": true,
}

func (m *module) downloadFile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if err := m.fileAllowed(r, id, false); err != nil {
		return err
	}
	return m.serveFile(w, r, id)
}

// serveFile sends a file's content. The caller has decided that the requester may read it (the portal decides for
// contacts, who have no technician permissions).
func (m *module) serveFile(w http.ResponseWriter, r *http.Request, id int64) error {
	var name, sha string
	var created time.Time
	if err := m.a.DB.QueryRow(r.Context(), `select name, sha256, created_at from files where id = $1`, id).Scan(&name, &sha, &created); err != nil {
		return notFound(err, "file")
	}
	path, err := blobPath(m.a, sha)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		slog.Error("file blob missing", "file_id", id, "sha256", sha, "err", err)
		return httpx.NotFound("file content")
	}
	defer f.Close()

	// The type is decided from the stored bytes, not from the name or the type recorded at upload.
	head := make([]byte, 512)
	n, _ := io.ReadFull(f, head)
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	contentType, disposition := http.DetectContentType(head[:n]), "inline"
	if !inlineTypes[baseType(contentType)] || activeExtensions[strings.ToLower(filepath.Ext(name))] || r.URL.Query().Get("download") == "1" {
		contentType, disposition = "application/octet-stream", "attachment"
	}
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "private, no-cache")
	if baseType(contentType) != "application/pdf" { // browsers' PDF viewers do not work inside a sandbox
		h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	}
	if cd := mime.FormatMediaType(disposition, map[string]string{"filename": name}); cd != "" {
		h.Set("Content-Disposition", cd)
	} else {
		h.Set("Content-Disposition", disposition)
	}
	http.ServeContent(w, r, "", created, f)
	return nil
}

// ---------------------------------------------------------------- update, delete

func (m *module) updateFile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := m.fileAllowed(r, id, true); err != nil {
		return err
	}
	clientID, found, err := clientOf(ctx, m.a.DB, "files", id)
	if err != nil {
		return err
	}
	if !found {
		return httpx.NotFound("file")
	}
	if err := fileOfClosedTicket(ctx, m.a.DB, id); err != nil {
		return err
	}
	set := &setter{}
	if in.has("name") {
		name := in.text("name")
		if name == nil && in.err == nil {
			return httpx.BadRequest("name cannot be empty")
		}
		if name != nil {
			set.set("name", cleanFileName(*name))
		}
	}
	if in.has("description") {
		set.set("description", in.text("description"))
	}
	if in.has("internal") {
		internal := in.flag("internal")
		if in.err == nil {
			var entityType *string
			if err := m.a.DB.QueryRow(ctx, `select entity_type from files where id = $1`, id).Scan(&entityType); err != nil {
				return notFound(err, "file")
			}
			if internal && (entityType == nil || *entityType != "ticket") {
				return httpx.BadRequest("only ticket attachments can be internal")
			}
		}
		set.set("internal", internal)
	}
	if in.has("folder_id") {
		folderID := in.id("folder_id")
		if in.err == nil {
			if err := m.checkFileFolder(ctx, folderID, &clientID, false); err != nil {
				return err
			}
		}
		set.set("folder_id", folderID)
	}
	if in.err != nil {
		return in.err
	}
	if set.empty() {
		return httpx.BadRequest("no fields provided")
	}
	if err := set.exec(ctx, m.a.DB, "files", id); err != nil {
		return err
	}
	row, err := m.fileRow(ctx, id)
	if err != nil {
		return err
	}
	name, _ := row["name"].(string)
	summary := name
	if in.has("internal") {
		if internal, _ := row["internal"].(bool); internal {
			summary += " (internal: hidden from the client portal)"
		} else {
			summary += " (shown in the client portal)"
		}
	}
	m.a.Audit(r, "update", "file", id, deref(clientID), summary)
	httpx.OK(w, row)
	return nil
}

func (m *module) deleteFile(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := m.fileAllowed(r, id, true); err != nil {
		return err
	}
	var name string
	var clientID *int64
	if err := m.a.DB.QueryRow(ctx, `select name, client_id from files where id = $1`, id).Scan(&name, &clientID); err != nil {
		return notFound(err, "file")
	}
	if err := fileOfClosedTicket(ctx, m.a.DB, id); err != nil {
		return err
	}
	if err := m.deleteFilesWhere(ctx, "id = $1", id); err != nil {
		return err
	}
	m.a.Audit(r, "delete", "file", id, deref(clientID), name)
	httpx.OK(w, map[string]any{"ok": true, "action": "delete"})
	return nil
}
