package update

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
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

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/backuparchive"
	"kajigger/internal/httpx"
	"kajigger/internal/release"
	"kajigger/internal/version"
)

// Restore from a backup on a new server's first-run page (docs/self-update.md, "A new server from a backup"). The
// page uploads an archive in pieces into the update folder, or picks one the updater found in the deployment folder's
// backups/incoming, and the server hands it to the updater as a restore run.
//
// Nobody can sign in yet, so everything here but the progress of a restore asks for the setup code (app/setup.go), and
// works only while the server has no users and holds no data. It can do no more than creating the first administrator
// could: an upload is bounded by the free space and replaced by the next one, and the updater never starts the image an
// archive names (it runs the restored database on its own).

const (
	// uploadChunk is the size of the pieces the page sends: small enough for proxies that limit a request's size.
	uploadChunk    = 4 << 20
	uploadChunkMax = 8 << 20
	uploadTTL      = 24 * time.Hour
	firstRunName   = "First-run page"
	// spaceMargin is left free on top of what an archive needs.
	spaceMargin = 1 << 30
	// maxUploadSize is the largest archive the page takes (larger ones go into backups/incoming); it also keeps the
	// size plus the margin from overflowing.
	maxUploadSize = 1 << 40
	// firstRunLogLines is how much of the run log the page is shown.
	firstRunLogLines = 40
)

var (
	uploadIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	runIDRe    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// uploadMu lets one request at a time change the upload folder.
	uploadMu sync.Mutex
)

// errSetUp means the server has users, so the first-run page is closed.
var errSetUp = &httpx.Error{Status: http.StatusConflict, Code: "set_up",
	Message: "This server is set up already. Sign in, and restore backups under Administration › Server backups."}

var errUploadGone = &httpx.Error{Status: http.StatusNotFound, Code: "not_found",
	Message: "This upload is gone: another upload replaced it, or it was not finished within a day. Upload the archive again."}

// diskFree is freeSpace; tests replace it.
var diskFree = freeSpace

// uploadMeta describes the upload in progress (uploads/<id>.json).
type uploadMeta struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"` // the file's name on the administrator's computer
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

func mountFirstRun(pub chi.Router, m *module) {
	h := httpx.H
	// The page follows a restore by its run ID, which only it knows, also once the restored server has users.
	pub.Get("/setup/restore/runs/{id}", h(m.firstRunProgress))
	open := pub.With(m.requireSetupCode)
	open.Get("/setup/restore", h(m.firstRunInfo))
	w := open.With(auth.RequireCSRFHeader)
	w.Post("/setup/restore/uploads", h(m.startUpload))
	w.Put("/setup/restore/uploads/{id}", h(m.putUploadPiece))
	w.Delete("/setup/restore/uploads/{id}", h(m.deleteUpload))
	w.Post("/setup/restore", h(m.startFirstRun))
}

func (m *module) uploadDir() string { return filepath.Join(m.a.Cfg.UpdateDir, release.UploadDir) }

// requireSetupCode lets a request through while the first-run page is open and when it carries the setup code.
func (m *module) requireSetupCode(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := m.a.CheckSetup(r)
		if errors.Is(err, app.ErrSetUp) {
			err = errSetUp
		}
		if err != nil {
			httpx.Fail(w, r, err)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// setUp returns errSetUp when the server has users, and app.ErrSetupClosed when it has none but was set up before.
func (m *module) setUp(ctx context.Context) error {
	state, err := m.a.SetupState(ctx)
	switch {
	case err != nil:
		return err
	case state == app.SetupComplete:
		return errSetUp
	case state == app.SetupClosed:
		return app.ErrSetupClosed
	}
	return nil
}

// firstRunBlocked says why the first-run page cannot restore right now ("" when it can), with the updater's
// heartbeat. It returns setUp's error once the page is closed.
func (m *module) firstRunBlocked(ctx context.Context) (string, *release.Updater, error) {
	if err := m.setUp(ctx); err != nil {
		return "", nil, err
	}
	var data bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from clients) or exists(select 1 from devices)
		or exists(select 1 from tickets)`).Scan(&data); err != nil {
		return "", nil, err
	}
	if data {
		return "This server already holds clients, devices, or tickets, so the first-run page does not replace its database. Restore by hand (docs/self-update.md, section 6).", nil, nil
	}
	if m.a.Cfg.UpdateDir == "" {
		return "This server has no updater (KAJIGGER_UPDATE_DIR is not set), so it cannot restore a backup here. Restore by hand (docs/self-update.md, section 6).", nil, nil
	}
	hb, ok, problem := m.updaterState()
	if !ok {
		return problem, hb, nil
	}
	if !hb.FirstRun {
		return "The updater on this server is older than restores on the first-run page. Restore by hand (docs/self-update.md, section 6).", hb, nil
	}
	if !hb.SetupMarker {
		return "The updater on this server is older than the server, so it cannot restore a backup here. Set KAJIGGER_UPDATER_IMAGE in .env to the updater of the server's release, run docker compose up -d, and try again.", hb, nil
	}
	if hb.Busy != "" && !jobEndedSince(m.readBackupStatus(), hb.UpdatedAt) {
		return "A backup job is running. Try again when it has finished.", hb, nil
	}
	if run, err := m.activeRun(ctx); err != nil {
		return "", hb, err
	} else if run != nil {
		return "A restore is running.", hb, nil
	}
	if m.a.Maint.Active() {
		return "Maintenance mode is on. Try again when it has ended.", hb, nil
	}
	if _, err := os.Stat(filepath.Join(m.a.Cfg.UpdateDir, release.RequestFile)); !errors.Is(err, fs.ErrNotExist) {
		return "The updater has not taken the last request yet. Try again in a moment.", hb, nil
	}
	return "", hb, nil
}

// archiveView describes an archive for the page: what is in it, whether this server's own master key opens it, and
// whether it is from a newer version than this server.
func (m *module) archiveView(h backuparchive.Header) map[string]any {
	return map[string]any{"name": h.Name, "created_at": h.CreatedAt, "version": h.Version, "kind": h.Kind,
		"opens": backuparchive.Opens(h, m.a.Cfg.MasterKey), "newer": newerThanThis(h.Version)}
}

// newerThanThis reports whether a backup was taken with a newer version than this server runs (a server built from
// source has no version to compare with).
func newerThanThis(v string) bool {
	return version.IsRelease(version.Version) && version.Compare(v, version.Version) > 0
}

func readArchiveHeader(p string) (backuparchive.Header, error) {
	f, err := os.Open(p)
	if err != nil {
		return backuparchive.Header{}, err
	}
	defer f.Close()
	h, _, err := backuparchive.ReadHeader(f)
	return h, err
}

// GET /setup/restore: whether the first-run page can restore, and the archives in backups/incoming.
func (m *module) firstRunInfo(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m.expireUploads(ctx)
	blocked, hb, err := m.firstRunBlocked(ctx)
	if err != nil {
		return err
	}
	incoming := []map[string]any{}
	hostDir := ""
	if hb != nil {
		hostDir = hb.HostDir
		for _, in := range hb.Incoming {
			v := map[string]any{"file": in.File, "size": in.Size, "modified_at": in.ModifiedAt}
			if in.Header != nil {
				v["archive"] = m.archiveView(*in.Header)
			} else {
				v["error"] = in.Error
			}
			incoming = append(incoming, v)
		}
	}
	httpx.OK(w, map[string]any{"blocked": blocked, "incoming": incoming, "host_dir": hostDir, "chunk_size": uploadChunk})
	return nil
}

// POST /setup/restore/uploads {name, size}: starts an upload, replacing any other. The archive must fit with room to
// spare where uploads and backups go.
func (m *module) startUpload(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Size < 64 {
		return httpx.BadRequest("This file is too small to be a backup archive.")
	}
	if in.Size > maxUploadSize {
		return httpx.BadRequest(fmt.Sprintf("The page takes archives up to %s. Copy a larger one into backups/incoming on the server instead.",
			byteText(maxUploadSize)))
	}
	blocked, hb, err := m.firstRunBlocked(ctx)
	if err != nil {
		return err
	}
	if blocked != "" {
		return httpx.Conflict(blocked)
	}
	need := in.Size + spaceMargin
	if free, err := diskFree(m.a.Cfg.UpdateDir); err == nil && free < need {
		return httpx.Conflict(fmt.Sprintf("Not enough free space for this upload: %s free, %s needed. Copy the archive into backups/incoming on the server instead, or free some space.",
			byteText(free), byteText(need)))
	}
	if hb != nil && hb.BackupsFree > 0 && hb.BackupsFree < need {
		return httpx.Conflict(fmt.Sprintf("Not enough free space where backups go: %s free, %s needed to unpack this archive. Free some space and try again.",
			byteText(hb.BackupsFree), byteText(need)))
	}
	meta, err := m.uploads().start(in.Name, in.Size)
	if err != nil {
		return err
	}
	slog.Info("archive upload started on the first-run page", "size", in.Size, "from", httpx.ClientIP(r))
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": meta.ID, "chunk_size": uploadChunk})
	return nil
}

// PUT /setup/restore/uploads/{id}?offset=: the next piece of an upload. A piece that does not start where the upload
// ends is not written; the answer says where to go on from (a piece sent again after a lost answer, say). The last
// piece makes the upload an archive, whose header the answer describes.
func (m *module) putUploadPiece(w http.ResponseWriter, r *http.Request) error {
	if err := m.setUp(r.Context()); err != nil {
		return err
	}
	offset, err := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	if err != nil || offset < 0 {
		return httpx.BadRequest("offset must be a number of bytes")
	}
	httpx.TrustBody(r) // the caller has the setup code (requireSetupCode)
	got, err := m.uploads().put(chi.URLParam(r, "id"), offset, http.MaxBytesReader(w, r.Body, uploadChunkMax))
	if err != nil {
		return err
	}
	out := map[string]any{"received": got.Received, "size": got.Size}
	if got.Done {
		out["done"] = true
		out["archive"] = m.archiveView(got.Header)
	}
	httpx.OK(w, out)
	return nil
}

// DELETE /setup/restore/uploads/{id}: drops an upload.
func (m *module) deleteUpload(w http.ResponseWriter, r *http.Request) error {
	if err := m.setUp(r.Context()); err != nil {
		return err
	}
	m.uploads().remove(chi.URLParam(r, "id"))
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// expireUploads deletes an upload not touched for a day, and every upload once the server is set up.
func (m *module) expireUploads(ctx context.Context) {
	if m.a.Cfg.UpdateDir == "" {
		return
	}
	s := m.uploads()
	if !s.any() {
		return
	}
	err := m.setUp(ctx)
	s.expire(errors.Is(err, errSetUp) || errors.Is(err, app.ErrSetupClosed), uploadTTL)
}

func (m *module) uploads() uploadStore { return uploadStore{dir: m.uploadDir()} }

// uploadStore keeps the archive uploaded on the first-run page: <id>.json describes it, <id>.partial grows piece by
// piece, and becomes <id>.itkj-backup when complete. There is one upload at a time.
type uploadStore struct{ dir string }

// uploadState is where an upload stands after a piece.
type uploadState struct {
	Received, Size int64
	Done           bool
	Header         backuparchive.Header
}

// start begins an upload, deleting any other.
func (s uploadStore) start(name string, size int64) (uploadMeta, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uploadMeta{}, err
	}
	meta := uploadMeta{ID: hex.EncodeToString(b[:]), Name: cleanFileName(name), Size: size, CreatedAt: time.Now().UTC()}
	uploadMu.Lock()
	defer uploadMu.Unlock()
	if err := os.RemoveAll(s.dir); err != nil {
		return meta, err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return meta, err
	}
	if err := release.WriteJSON(s.dir, meta.ID+".json", meta, 0o600); err != nil {
		return meta, err
	}
	return meta, os.WriteFile(filepath.Join(s.dir, meta.ID+".partial"), nil, 0o600)
}

func (s uploadStore) meta(id string) (*uploadMeta, error) {
	if !uploadIDRe.MatchString(id) {
		return nil, errUploadGone
	}
	var meta uploadMeta
	found, err := release.ReadJSON(s.dir, id+".json", &meta)
	if err != nil {
		return nil, err
	}
	if !found || meta.ID != id {
		return nil, errUploadGone
	}
	return &meta, nil
}

// put appends a piece that starts at offset. A piece that does not start where the upload ends is not written.
func (s uploadStore) put(id string, offset int64, body io.Reader) (uploadState, error) {
	uploadMu.Lock()
	defer uploadMu.Unlock()
	meta, err := s.meta(id)
	if err != nil {
		return uploadState{}, err
	}
	part, done := filepath.Join(s.dir, id+".partial"), s.archive(id)
	if _, err := os.Stat(done); err == nil {
		return s.finished(meta, done)
	}
	fi, err := os.Stat(part)
	if errors.Is(err, fs.ErrNotExist) {
		return uploadState{}, errUploadGone
	}
	if err != nil {
		return uploadState{}, err
	}
	cur := fi.Size()
	if offset != cur {
		return uploadState{Received: cur, Size: meta.Size}, nil
	}
	// The space was checked when the upload started, but something else may have taken it since: stop short of the
	// margin rather than fill the volume (on many hosts the database's too).
	if free, err := diskFree(s.dir); err == nil && free < min(meta.Size-cur, uploadChunkMax)+spaceMargin {
		return uploadState{}, httpx.Conflict(fmt.Sprintf("The server is running out of space (%s free), so the upload stopped. Free some space, or copy the archive into backups/incoming on the server instead.",
			byteText(free)))
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return uploadState{}, err
	}
	n, err := io.Copy(f, io.LimitReader(body, meta.Size-cur+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		err = httpx.BadRequest(fmt.Sprintf("A piece may be at most %s.", byteText(tooBig.Limit)))
	case err == nil && cur+n > meta.Size:
		err = httpx.BadRequest("The file is larger than the upload said it would be.")
	}
	if err != nil {
		_ = os.Truncate(part, cur)
		return uploadState{}, err
	}
	if cur+n < meta.Size {
		return uploadState{Received: cur + n, Size: meta.Size}, nil
	}
	if err := os.Rename(part, done); err != nil {
		return uploadState{}, err
	}
	return s.finished(meta, done)
}

// finished reads a complete upload's header. A file that is not an archive is deleted.
func (s uploadStore) finished(meta *uploadMeta, p string) (uploadState, error) {
	h, err := readArchiveHeader(p)
	if err != nil {
		_ = os.Remove(p)
		_ = os.Remove(filepath.Join(s.dir, meta.ID+".json"))
		return uploadState{}, notArchive(nonEmpty(meta.Name, "This file"), err.Error())
	}
	return uploadState{Received: meta.Size, Size: meta.Size, Done: true, Header: h}, nil
}

// notArchive refuses a file that cannot be read as a backup archive, with the reason.
func notArchive(name, reason string) error {
	if reason == backuparchive.ErrNotArchive.Error() {
		return httpx.BadRequest(name + " is not an IT-Kajigger backup archive.")
	}
	return httpx.BadRequest(name + " cannot be read as a backup archive: " + reason + ".")
}

// archive is where a complete upload is.
func (s uploadStore) archive(id string) string { return filepath.Join(s.dir, id+backuparchive.Ext) }

// header reads a complete upload's header.
func (s uploadStore) header(id string) (backuparchive.Header, error) {
	if !uploadIDRe.MatchString(id) {
		return backuparchive.Header{}, errUploadGone
	}
	uploadMu.Lock()
	defer uploadMu.Unlock()
	h, err := readArchiveHeader(s.archive(id))
	if errors.Is(err, fs.ErrNotExist) {
		return h, errUploadGone
	}
	if err != nil {
		return h, notArchive("The upload", err.Error())
	}
	return h, nil
}

func (s uploadStore) remove(id string) {
	if !uploadIDRe.MatchString(id) {
		return
	}
	uploadMu.Lock()
	defer uploadMu.Unlock()
	for _, ext := range []string{".json", ".partial", backuparchive.Ext} {
		_ = os.Remove(filepath.Join(s.dir, id+ext))
	}
}

func (s uploadStore) any() bool {
	entries, err := os.ReadDir(s.dir)
	return err == nil && len(entries) > 0
}

// expire deletes what was not touched for ttl, or everything when all is set.
func (s uploadStore) expire(all bool, ttl time.Duration) {
	uploadMu.Lock()
	defer uploadMu.Unlock()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if all || time.Since(fi.ModTime()) > ttl {
			_ = os.RemoveAll(filepath.Join(s.dir, e.Name()))
		}
	}
}

func cleanFileName(s string) string {
	s = filepath.Base(strings.ReplaceAll(s, `\`, "/"))
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// keyRequired and wrongKey are the answers when the master key does not open the archive.
var (
	keyRequired = &httpx.Error{Status: http.StatusBadRequest, Code: "key_required",
		Message: "This server's master key does not open the archive. Enter the master key of the server the backup came from: KAJIGGER_MASTER_KEY in its .env."}
	wrongKey = &httpx.Error{Status: http.StatusBadRequest, Code: "wrong_key",
		Message: "This master key does not open the archive. Enter KAJIGGER_MASTER_KEY from the .env of the server the backup came from."}
)

// parseMasterKey reads a typed master key: 64 hexadecimal characters, also pasted as the whole .env line.
func parseMasterKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimSpace(strings.TrimPrefix(s, "KAJIGGER_MASTER_KEY="))
	s = strings.Trim(s, `"'`)
	k, err := hex.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, &httpx.Error{Status: http.StatusBadRequest, Code: "bad_key",
			Message: "A master key is 64 hexadecimal characters (0-9 and a-f): KAJIGGER_MASTER_KEY in the .env of the server the backup came from."}
	}
	return k, nil
}

// POST /setup/restore {upload | incoming, master_key}: restores an archive on this new server. The master key is
// needed only when this server's own key does not open the archive.
func (m *module) startFirstRun(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var in struct {
		Upload    string `json:"upload"`
		Incoming  string `json:"incoming"`
		MasterKey string `json:"master_key"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	blocked, hb, err := m.firstRunBlocked(ctx)
	if err != nil {
		return err
	}
	if blocked != "" {
		return httpx.Conflict(blocked)
	}
	var h backuparchive.Header
	var ref string
	switch {
	case in.Upload != "" && in.Incoming == "":
		if h, err = m.uploads().header(in.Upload); err != nil {
			return err
		}
		ref = release.ArchiveUpload + in.Upload
	case in.Incoming != "" && in.Upload == "":
		var found *release.Incoming
		for i := range hb.Incoming {
			if hb.Incoming[i].File == in.Incoming {
				found = &hb.Incoming[i]
			}
		}
		if found == nil {
			return httpx.NotFound("archive " + in.Incoming + " in backups/incoming")
		}
		if found.Header == nil {
			return notArchive(in.Incoming, found.Error)
		}
		h, ref = *found.Header, release.ArchiveIncoming+in.Incoming
	default:
		return httpx.BadRequest("Choose an uploaded archive or one in backups/incoming.")
	}
	key := m.a.Cfg.MasterKey
	typed := strings.TrimSpace(in.MasterKey) != ""
	if typed {
		if key, err = parseMasterKey(in.MasterKey); err != nil {
			return err
		}
	}
	if !backuparchive.Opens(h, key) {
		if typed {
			return wrongKey
		}
		return keyRequired
	}
	if !backuparchive.NameRe.MatchString(h.Name) {
		return httpx.BadRequest("The archive does not name a backup, so it was not made by IT-Kajigger.")
	}
	if newerThanThis(h.Version) {
		return httpx.Conflict(fmt.Sprintf("This backup was taken with version %s, which is newer than the %s this server runs. Install %s or later, then restore it.",
			h.Version, version.Version, h.Version))
	}
	sealed, err := backuparchive.SealKey(m.a.Cfg.MasterKey, key)
	if err != nil {
		return err
	}
	var id string
	// Inserted only while there are no users: creating the first administrator and this exclude each other.
	err = m.a.DB.QueryRow(ctx, `insert into update_runs(kind, backup_name, from_version, to_version, manifest, signature,
		requested_by_name, status) select 'restore', $1, $2, $2, '', '', $3, $4::text::jsonb where not exists (select 1 from users)
		returning id::text`, h.Name, version.Version, firstRunName, `{"source":"`+release.SourceFirstRun+`"}`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return errSetUp
	}
	if err != nil {
		if strings.Contains(err.Error(), "update_runs_one_active") {
			return httpx.Conflict("A restore is running.")
		}
		return err
	}
	req := release.Request{RunID: id, Phase: release.PhaseRestore, Kind: release.RunRestore, Source: release.SourceFirstRun,
		Archive: ref, Backup: h.Name, SealedKey: sealed, RequestedBy: firstRunName, RequestedFrom: httpx.ClientIP(r),
		RequestedAt: time.Now()}
	if err := m.fillRestoreRequest(ctx, &req, ""); err != nil {
		return err
	}
	if err := release.WriteJSON(m.a.Cfg.UpdateDir, release.RequestFile, req, 0o600); err != nil {
		_, _ = m.a.DB.Exec(ctx, `update update_runs set state = 'failed', finished_at = now(), error = $2 where id::text = $1`, id,
			"The request could not be handed to the updater: "+err.Error())
		return err
	}
	slog.Info("restore requested on the first-run page", "run", id, "backup", h.Name, "version", h.Version, "from", req.RequestedFrom)
	httpx.JSON(w, http.StatusCreated, map[string]any{"run_id": id})
	return nil
}

// GET /setup/restore/runs/{id}: how a restore started on the first-run page is going, by its run ID (only the page
// that started it knows it). It is read from the updater's status file while the run is the updater's latest, so it
// carries on through the switch to the restored server, whose database did not know the run until the end.
func (m *module) firstRunProgress(w http.ResponseWriter, r *http.Request) error {
	id := chi.URLParam(r, "id")
	if !runIDRe.MatchString(id) {
		return httpx.NotFound("restore")
	}
	var st release.Status
	found := false
	if dir := m.a.Cfg.UpdateDir; dir != "" {
		if ok, err := release.ReadJSON(dir, release.StatusFile, &st); err == nil && ok {
			if st.RunID != id && st.Restore != nil && st.Restore.RunID == id {
				st = *st.Restore
			}
			found = st.RunID == id
		}
	}
	if !found {
		var state, errText string
		var raw []byte
		err := m.a.DB.QueryRow(r.Context(), `select state, error, status from update_runs where id::text = $1`, id).Scan(&state, &errText, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("restore")
		}
		if err != nil {
			return err
		}
		st = release.Status{}
		_ = json.Unmarshal(raw, &st)
		st.RunID, st.State, st.Error = id, state, errText
	}
	if st.Source != release.SourceFirstRun {
		return httpx.NotFound("restore")
	}
	log := st.Log
	if len(log) > firstRunLogLines {
		log = log[len(log)-firstRunLogLines:]
	}
	if st.Steps == nil {
		st.Steps = []release.StepLog{}
	}
	if log == nil {
		log = []release.LogLine{}
	}
	httpx.OK(w, map[string]any{"id": id, "state": st.State, "error": st.Error, "steps": st.Steps, "log": log,
		"backup": st.Backup, "backup_version": st.BackupVersion, "backup_taken_at": st.BackupTakenAt, "version": st.To,
		"updated_at": st.UpdatedAt})
	return nil
}

// byteText is a size for people.
func byteText(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d KiB", (n+1023)/1024)
}
