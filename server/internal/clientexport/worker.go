package clientexport

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/serverhealth"
)

const (
	maxAttempts   = 3
	heartbeat     = 30 * time.Second
	staleAfter    = 5 * time.Minute // without a heartbeat, the server that was building it has stopped
	buildTimeout  = 2 * time.Hour
	orphanAge     = time.Hour
	keepFree      = 2 << 30 // the free space an export leaves on the server, as the file library does
	claimInterval = 3 * time.Second
	sweepInterval = time.Minute
)

var (
	errCanceled = errors.New("the export was deleted while it was being made")
	errNoSpace  = errors.New("the server does not have room for this export: it would keep less than 2 GiB free")
)

// Dir is the folder with the finished exports. Server backups skip it (internal/updater): a copy in a backup would
// outlive the expiry.
func Dir(a *app.App) string { return filepath.Join(a.Cfg.DataDir, "exports") }

// StartWorkers makes queued exports and deletes expired ones until ctx ends.
func StartWorkers(ctx context.Context, a *app.App) {
	m := &module{a}
	go every(ctx, claimInterval, "make client exports", func() error {
		if a.Maint.Active() {
			return nil
		}
		return m.buildNext(ctx)
	})
	go every(ctx, sweepInterval, "delete expired client exports", func() error {
		if a.Maint.Active() {
			return nil
		}
		return m.sweep(ctx)
	})
}

func every(ctx context.Context, d time.Duration, what string, run func() error) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		func() {
			defer func() {
				if v := recover(); v != nil {
					slog.Error("panic: "+what, "err", v, "stack", string(debug.Stack()))
				}
			}()
			if err := run(); err != nil && ctx.Err() == nil {
				slog.Error(what, "err", err)
			}
		}()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// job is an export this server is making. The attempt number tells it from a later try at the same export.
type job struct {
	id       int64
	clientID *int64
	attempt  int
	notes    bool
}

// buildNext makes the oldest waiting export, if there is one.
func (m *module) buildNext(ctx context.Context) error {
	var j job
	err := m.a.DB.QueryRow(ctx, `update client_exports set status = 'building', attempts = attempts + 1, heartbeat_at = now()
		where id = (select id from client_exports
			where status = 'queued' or status = 'building' and heartbeat_at < now() - $1::text::interval and attempts < $2
			order by created_at, id limit 1 for update skip locked)
		returning id, client_id, attempts, include_notes`, seconds(staleAfter), maxAttempts).Scan(&j.id, &j.clientID, &j.attempt, &j.notes)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	bctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	bctx, stop := context.WithTimeout(bctx, buildTimeout)
	defer stop()
	go m.beat(bctx, cancel, j)
	err = m.build(bctx, j)
	switch {
	case err == nil:
		return nil
	case errors.Is(context.Cause(bctx), errCanceled):
		return nil // deleted by a technician, or taken over
	case ctx.Err() != nil:
		// The server is stopping: not a failed try. The next start continues.
		end, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer done()
		_, err := m.a.DB.Exec(end, `update client_exports set status = 'queued', attempts = attempts - 1, heartbeat_at = null
			where id = $1 and status = 'building' and attempts = $2`, j.id, j.attempt)
		return err
	}
	slog.Error("client export failed", "export_id", j.id, "err", err)
	reason := "Something went wrong while making the export. The server log has the details."
	switch {
	case errors.Is(err, errGone), errors.Is(err, errNoSpace):
		reason = upperFirst(err.Error()) + "."
	case errors.Is(err, context.DeadlineExceeded):
		reason = "Making the export took more than two hours, so it was stopped."
	}
	_, err = m.a.DB.Exec(ctx, `update client_exports set status = 'failed', error = $3, ended_at = now() where id = $1 and status = 'building' and attempts = $2`,
		j.id, j.attempt, reason)
	return err
}

// beat shows that the export is still being made, and stops the work once the export is no longer this server's.
func (m *module) beat(ctx context.Context, cancel context.CancelCauseFunc, j job) {
	t := time.NewTicker(heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		tag, err := m.a.DB.Exec(ctx, `update client_exports set heartbeat_at = now() where id = $1 and status = 'building' and attempts = $2`, j.id, j.attempt)
		if err == nil && tag.RowsAffected() == 0 {
			cancel(errCanceled)
			return
		}
	}
}

func (m *module) build(ctx context.Context, j job) error {
	if j.clientID == nil {
		return errGone
	}
	src, err := gather(ctx, m.a, *j.clientID, j.notes)
	if err != nil {
		return err
	}
	dir := Dir(m.a)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var need int64
	for _, f := range src.files {
		need += f.size
	}
	if err := checkSpace(dir, need); err != nil {
		return err
	}

	name := randomName()
	part := filepath.Join(dir, name+".part")
	out, err := os.OpenFile(part, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(part) //nolint:errcheck // gone once it is renamed
	defer out.Close()
	zipKey, vaultKey := newKey(), newKey()
	if err := pack(ctx, m.a, src, out, zipKey, vaultKey, time.Now()); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	info, err := out.Stat()
	if err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	final := filepath.Join(dir, name)
	if err := os.Rename(part, final); err != nil {
		return err
	}
	finished := false
	defer func() {
		if !finished {
			m.removeFile(name)
		}
	}()

	zipEnc, err := m.a.Vault.Seal(zipKey)
	if err != nil {
		return err
	}
	vaultEnc, err := m.a.Vault.Seal(vaultKey)
	if err != nil {
		return err
	}
	counts, err := json.Marshal(src.counts)
	if err != nil {
		return err
	}
	if src.warnings == nil {
		src.warnings = []string{}
	}
	tag, err := m.a.DB.Exec(ctx, `update client_exports set status = 'ready', ready_at = now(), expires_at = now() + make_interval(hours => 24 * days),
			heartbeat_at = null, error = null, file_name = $3, size = $4, zip_key_enc = $5, vault_key_enc = $6, contents = $7::text::jsonb, warnings = $8
		where id = $1 and status = 'building' and attempts = $2`, j.id, j.attempt, name, info.Size(), zipEnc, vaultEnc, string(counts), src.warnings)
	finished = err == nil && tag.RowsAffected() == 1 // else a technician deleted the export at the last moment
	return err
}

// checkSpace refuses an export of about need bytes that would leave too little room on the server.
func checkSpace(dir string, need int64) error {
	free, err := serverhealth.FreeBytes(dir)
	if err != nil {
		return nil // not known on this system
	}
	if free < uint64(need)+keepFree {
		return errNoSpace
	}
	return nil
}

func (m *module) removeFile(name string) {
	if err := os.Remove(filepath.Join(Dir(m.a), name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("a client export's file could not be deleted yet; trying again within the hour", "err", err)
	}
}

// ---------------------------------------------------------------- expiry

// sweep ends the exports whose time is up and deletes files that belong to none.
func (m *module) sweep(ctx context.Context) error {
	if err := m.expire(ctx); err != nil {
		return err
	}
	if _, err := m.a.DB.Exec(ctx, `update client_exports set status = 'failed', ended_at = now(),
			error = 'The server stopped each time while making the export.'
		where status = 'building' and heartbeat_at < now() - $1::text::interval and attempts >= $2`, seconds(staleAfter), maxAttempts); err != nil {
		return err
	}
	return m.reconcile(ctx)
}

func (m *module) expire(ctx context.Context) error {
	rows, err := m.a.DB.Query(ctx, `with due as (select id, file_name from client_exports where status = 'ready' and expires_at <= now() for update skip locked)
		update client_exports e set status = 'expired', ended_at = now(), file_name = null, zip_key_enc = null, vault_key_enc = null
		from due where e.id = due.id returning e.id, coalesce(e.client_id, 0), e.client_name, due.file_name`)
	if err != nil {
		return err
	}
	type ended struct {
		id, client int64
		name, file string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ended, error) {
		var e ended
		err := r.Scan(&e.id, &e.client, &e.name, &e.file)
		return e, err
	})
	if err != nil {
		return err
	}
	for _, e := range list {
		m.removeFile(e.file)
		m.a.AuditMetaAs(ctx, 0, "", e.client, "expire", "client_export", e.id, "The export of "+e.name+" expired; its file and keys were deleted", nil)
	}
	return nil
}

var fileName = regexp.MustCompile(`^[0-9a-f]{32}(\.part)?$`)

// reconcile compares the folder with the table. A file without an export is what a crash or a failed delete left
// behind. An export without its file (after a server was restored from a backup, which has no exports) ends.
func (m *module) reconcile(ctx context.Context) error {
	entries, err := os.ReadDir(Dir(m.a))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	present := []string{}
	for _, e := range entries {
		present = append(present, e.Name())
	}
	rows, err := m.a.DB.Query(ctx, `select file_name from client_exports where status = 'ready'`)
	if err != nil {
		return err
	}
	wanted, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, w := range wanted {
		keep[w] = true
	}
	for _, e := range entries {
		if keep[e.Name()] || !fileName.MatchString(e.Name()) {
			continue
		}
		// A file that is being written has just changed.
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > orphanAge {
			m.removeFile(e.Name())
		}
	}
	// Only exports older than the look at the folder: a new one may have been finished since.
	_, err = m.a.DB.Exec(ctx, `update client_exports set status = 'failed', ended_at = now(), file_name = null, zip_key_enc = null, vault_key_enc = null,
			error = 'The file is no longer on the server. Make a new export.'
		where status = 'ready' and ready_at < now() - interval '10 minutes' and not file_name = any($1)`, present)
	return err
}

func randomName() string {
	b := make([]byte, 16)
	rand.Read(b) //nolint:errcheck // never fails (crypto/rand)
	return hex.EncodeToString(b)
}

func seconds(d time.Duration) string { return fmt.Sprintf("%d seconds", int(d.Seconds())) }

func upperFirst(s string) string { return strings.ToUpper(s[:1]) + s[1:] }
