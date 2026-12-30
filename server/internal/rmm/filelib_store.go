package rmm

// File library storage (docs/plans/file-library.md section 2): uploads arrive in chunks under
// DATA_DIR/library/uploads/<id>; a finished upload is hashed by the server and stored once per SHA-256 under
// DATA_DIR/library/<first 2 hex>/<sha256>, apart from documentation files, so neither feature's cleanup touches the
// other's content.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

const (
	libraryMaxSize    = 4 << 30 // the largest file (Q4)
	libraryChunkSize  = 8 << 20 // below the request body limit of common reverse proxies
	libraryKeepFree   = 2 << 30 // an upload that would leave less free space on the server is refused
	libraryUploadTTL  = 24 * time.Hour
	libraryKeepRecent = 5 // versions kept per file (the current one always)
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)
var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// libMu serializes storing a blob against removing one, so a blob is never removed while a version that shares its
// content is being added.
var libMu sync.Mutex

// uploadLocks serializes the chunks of one upload.
var uploadLocks sync.Map // upload id -> *sync.Mutex

func uploadLock(id string) *sync.Mutex {
	l, _ := uploadLocks.LoadOrStore(id, &sync.Mutex{})
	return l.(*sync.Mutex)
}

func (m *module) libraryDir() string { return filepath.Join(m.a.Cfg.DataDir, "library") }

func (m *module) libraryBlob(sha string) (string, error) {
	if !sha256Hex.MatchString(sha) {
		return "", errors.New("library: invalid digest")
	}
	return filepath.Join(m.libraryDir(), sha[:2], sha), nil
}

func (m *module) uploadFile(id string) (string, error) {
	if !uuidRE.MatchString(id) {
		return "", httpx.NotFound("upload")
	}
	return filepath.Join(m.libraryDir(), "uploads", id), nil
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

var errLibraryTooLarge = &httpx.Error{Status: http.StatusRequestEntityTooLarge, Code: "TooLarge",
	Message: "the file is larger than 4 GiB, the most the file library takes"}

// POST /rmm/library/uploads {name, size, expected_sha256?}
func (m *module) startLibraryUpload(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Name           string `json:"name"`
		Size           int64  `json:"size"`
		ExpectedSHA256 string `json:"expected_sha256"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	switch {
	case in.Size <= 0:
		return httpx.BadRequest("the file is empty")
	case in.Size > libraryMaxSize:
		return errLibraryTooLarge
	}
	expected := strings.ToLower(strings.TrimSpace(in.ExpectedSHA256))
	if expected != "" && !sha256Hex.MatchString(expected) {
		return httpx.BadRequest("the SHA-256 from the vendor must be 64 hexadecimal characters")
	}
	dir := filepath.Join(m.libraryDir(), "uploads")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if free, err := diskFree(dir); err == nil && free-in.Size < libraryKeepFree {
		return &httpx.Error{Status: http.StatusInsufficientStorage, Code: "InsufficientStorage",
			Message: fmt.Sprintf("the server does not have room for this file: it would keep less than 2 GiB free (%s free now)", fmtBytes(free))}
	}
	id := newUUID()
	path, _ := m.uploadFile(id)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	f.Close()
	name := cleanLibraryName(in.Name)
	_, err = m.a.DB.Exec(r.Context(), `insert into library_uploads(id, user_id, name, size, expected_sha256) values($1, $2, $3, $4, nullif($5, ''))`,
		id, auth.From(r.Context()).ID, name, in.Size, expected)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id, "chunk_size": libraryChunkSize, "received": 0, "size": in.Size,
		"expires_at": time.Now().Add(libraryUploadTTL).UTC()})
	return nil
}

type libUpload struct {
	ID, Name string
	UserID   int64
	Size     int64
	Received int64
	Expected *string
	Updated  time.Time
}

// ownUpload loads an upload of the signed-in technician; anyone else's is not found.
func (m *module) ownUpload(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string, userID int64, lock bool) (*libUpload, error) {
	if !uuidRE.MatchString(id) {
		return nil, httpx.NotFound("upload")
	}
	u := &libUpload{ID: id}
	sql := `select user_id, name, size, received, expected_sha256, updated_at from library_uploads where id = $1`
	if lock {
		sql += " for update"
	}
	err := q.QueryRow(ctx, sql, id).Scan(&u.UserID, &u.Name, &u.Size, &u.Received, &u.Expected, &u.Updated)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (u.UserID != userID || time.Since(u.Updated) > libraryUploadTTL) {
		return nil, httpx.NotFound("upload")
	}
	return u, err
}

// GET /rmm/library/uploads/{uid}
func (m *module) getLibraryUpload(w http.ResponseWriter, r *http.Request) error {
	u, err := m.ownUpload(r.Context(), m.a.DB, chi.URLParam(r, "uid"), auth.From(r.Context()).ID, false)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"id": u.ID, "received": u.Received, "size": u.Size, "expires_at": u.Updated.Add(libraryUploadTTL).UTC()})
	return nil
}

// PUT /rmm/library/uploads/{uid}?offset=n: the next chunk as the raw body.
func (m *module) putLibraryChunk(w http.ResponseWriter, r *http.Request) error {
	ctx, id := r.Context(), chi.URLParam(r, "uid")
	l := uploadLock(id)
	l.Lock()
	defer l.Unlock()
	u, err := m.ownUpload(ctx, m.a.DB, id, auth.From(ctx).ID, false)
	if err != nil {
		return err
	}
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset != u.Received {
		return &httpx.Error{Status: http.StatusConflict, Code: "WrongOffset", Message: "the chunk does not continue the upload",
			Fields: map[string]any{"received": u.Received}}
	}
	path, err := m.uploadFile(id)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return httpx.NotFound("upload")
	}
	defer f.Close()
	// A chunk that failed halfway left bytes past what was recorded; they are written again.
	if err := f.Truncate(u.Received); err != nil {
		return err
	}
	if _, err := f.Seek(u.Received, io.SeekStart); err != nil {
		return err
	}
	room := min(int64(libraryChunkSize), u.Size-u.Received)
	n, err := io.Copy(f, io.LimitReader(r.Body, room+1))
	if err != nil {
		_ = f.Truncate(u.Received)
		return httpx.BadRequest("the chunk could not be read: " + err.Error())
	}
	if n > room {
		_ = f.Truncate(u.Received)
		return httpx.BadRequest(fmt.Sprintf("a chunk may hold at most %d bytes, and no more than the file's size", room))
	}
	if n == 0 && u.Received < u.Size {
		return httpx.BadRequest("the chunk is empty")
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `update library_uploads set received = $2, updated_at = now() where id = $1`, id, u.Received+n); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"received": u.Received + n})
	return nil
}

// DELETE /rmm/library/uploads/{uid}
func (m *module) cancelLibraryUpload(w http.ResponseWriter, r *http.Request) error {
	ctx, id := r.Context(), chi.URLParam(r, "uid")
	if _, err := m.ownUpload(ctx, m.a.DB, id, auth.From(ctx).ID, false); err != nil {
		return err
	}
	l := uploadLock(id)
	l.Lock()
	defer l.Unlock()
	m.dropUpload(ctx, id)
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) dropUpload(ctx context.Context, id string) {
	if path, err := m.uploadFile(id); err == nil {
		_ = os.Remove(path)
	}
	_, _ = m.a.DB.Exec(ctx, `delete from library_uploads where id = $1`, id)
	uploadLocks.Delete(id)
}

// storedBlob is a finished upload, hashed and stored.
type storedBlob struct {
	SHA256, Name string
	Size         int64
	IsZip        bool
	Zip          zipFacts
}

// finishUpload checks a complete upload of the technician (size, SHA-256 against the vendor's, zip contents), stores
// its content, removes the upload, and calls insert to add the version that points at the content. insert runs under
// libMu, from placing the blob to the version's insert, so a delete or prune of another version with the same content
// cannot remove the blob in between (review D1-21). When insert fails, the blob is removed again unless another
// version uses it, and insert's error is returned.
//
// accept (optional) checks the content before the upload is used up: when it refuses, the upload stays, so the
// technician can change a setting (keep an archive as a file, confirm a flagged file) and try again without sending it
// again. A refused hash drops the upload: that content is not the file the technician meant.
func (m *module) finishUpload(ctx context.Context, id string, userID int64, accept func(*storedBlob) error, insert func(*storedBlob) error) (*storedBlob, error) {
	l := uploadLock(id)
	l.Lock()
	defer l.Unlock()
	u, err := m.ownUpload(ctx, m.a.DB, id, userID, false)
	if err != nil {
		return nil, err
	}
	if u.Received != u.Size {
		return nil, &httpx.Error{Status: http.StatusConflict, Code: "UploadIncomplete",
			Message: fmt.Sprintf("the upload is not complete (%d of %d bytes)", u.Received, u.Size), Fields: map[string]any{"received": u.Received}}
	}
	path, err := m.uploadFile(id)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, httpx.NotFound("upload")
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	f.Close()
	if err != nil {
		return nil, err
	}
	if n != u.Size {
		m.dropUpload(ctx, id)
		return nil, httpx.BadRequest("the upload's content does not have the size it was started with; upload the file again")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if u.Expected != nil && *u.Expected != sum {
		m.dropUpload(ctx, id)
		return nil, &httpx.Error{Status: http.StatusUnprocessableEntity, Code: "HashMismatch",
			Message: "the file's SHA-256 is not the one from the vendor, so it was not stored: " + sum}
	}
	b := &storedBlob{SHA256: sum, Name: u.Name, Size: n}
	// An archive whose content is already stored keeps the facts read then; anything else is read now.
	var known bool
	err = m.a.DB.QueryRow(ctx, `select is_zip, coalesce(zip_problem, ''), coalesce(zip_entries, 0), coalesce(zip_unpacked, 0)
		from library_versions where sha256 = $1 limit 1`, sum).Scan(&b.IsZip, &b.Zip.Problem, &b.Zip.Entries, &b.Zip.Unpacked)
	if err == nil {
		known = true
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if !known {
		facts, isZip, err := inspectZip(path)
		if err != nil {
			return nil, err
		}
		b.IsZip, b.Zip = isZip, facts
	}
	if accept != nil {
		if err := accept(b); err != nil {
			return nil, err
		}
	}
	final, err := m.libraryBlob(sum)
	if err != nil {
		return nil, err
	}
	libMu.Lock()
	defer libMu.Unlock()
	if _, err := os.Stat(final); err == nil {
		_ = os.Remove(path)
	} else {
		if err := os.MkdirAll(filepath.Dir(final), 0o750); err != nil {
			return nil, err
		}
		if err := os.Rename(path, final); err != nil {
			return nil, err
		}
	}
	_, _ = m.a.DB.Exec(ctx, `delete from library_uploads where id = $1`, id)
	uploadLocks.Delete(id)
	if err := insert(b); err != nil {
		m.dropBlobIfUnusedLocked(ctx, b.SHA256)
		return nil, err
	}
	return b, nil
}

// dropBlobIfUnusedLocked removes stored content that no version points at. The caller holds libMu.
func (m *module) dropBlobIfUnusedLocked(ctx context.Context, sum string) {
	var used bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from library_versions where sha256 = $1)`, sum).Scan(&used); err != nil || used {
		return
	}
	if path, err := m.libraryBlob(sum); err == nil {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			slog.Warn("library: remove stored file", "sha256", sum, "err", err)
		}
	}
}

// pruneLibraryUploads deletes uploads nobody added to for a day, and stray files in the upload folder.
func (m *module) pruneLibraryUploads(ctx context.Context) {
	done, on := m.a.Maint.Begin()
	if on != nil {
		return // the files may be going into a backup; the next pass deletes them
	}
	defer done()
	rows, err := m.a.DB.Query(ctx, `delete from library_uploads where updated_at < now() - interval '24 hours' returning id::text`)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if path, err := m.uploadFile(id); err == nil {
			_ = os.Remove(path)
		}
		uploadLocks.Delete(id)
	}
	dir := filepath.Join(m.libraryDir(), "uploads")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < 2*libraryUploadTTL {
			continue
		}
		var exists bool
		if uuidRE.MatchString(e.Name()) {
			_ = m.a.DB.QueryRow(ctx, `select exists(select 1 from library_uploads where id = $1::uuid)`, e.Name()).Scan(&exists)
		}
		if !exists {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// cleanLibraryName reduces an uploaded file's name to one the device can use, keeping the extension.
func cleanLibraryName(name string) string {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	var b strings.Builder
	for _, r := range name {
		if libraryNameRune(r) {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := strings.Trim(strings.TrimSpace(b.String()), ".")
	if r := []rune(out); len(r) > 120 {
		out = string(r[len(r)-120:])
	}
	if out == "" || checkLibraryFileName(out) != "" {
		return "file"
	}
	return out
}

func fmtBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d bytes", n)
}
