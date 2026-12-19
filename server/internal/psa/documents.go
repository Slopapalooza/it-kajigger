package psa

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Documents (Markdown). A null client makes a document a global knowledge base article. Every change to the
// title or content first saves the previous revision to document_versions.

func (m *module) documentRoutes(r chi.Router) {
	r.Get("/", httpx.H(m.listDocuments))
	r.Post("/", httpx.H(m.createDocument))
	r.Get("/{id}", httpx.H(m.getDocument))
	r.Patch("/{id}", httpx.H(m.updateDocument))
	r.Delete("/{id}", httpx.H(m.deleteDocument))
	r.Post("/{id}/restore", httpx.H(m.restoreDocument))
	r.Get("/{id}/versions", httpx.H(m.listDocumentVersions))
	r.Get("/{id}/versions/{versionId}", httpx.H(m.getDocumentVersion))
	r.Post("/{id}/versions/{versionId}/restore", httpx.H(m.restoreDocumentVersion))
}

const documentMeta = `t.id, t.client_id, t.folder_id, t.title, t.is_template, t.portal_visible, t.created_by, t.updated_by, t.archived_at,
	t.created_at, t.updated_at, c.name as client_name, fo.name as folder_name, cu.name as created_by_name,
	uu.name as updated_by_name, (select count(*) from document_versions v where v.document_id = t.id) as version_count`

// Lists carry a short plain excerpt instead of the content. A heading on the first line is left out: it usually
// repeats the title, and with the line breaks gone it would run into the first sentence.
const documentListCols = `select ` + documentMeta + `, left(regexp_replace(regexp_replace(t.content, '^\s*#[^\n]*\n', ''), '\s+', ' ', 'g'), 200) as excerpt`

const documentFrom = ` from documents t
	left join clients c on c.id = t.client_id
	left join folders fo on fo.id = t.folder_id
	left join users cu on cu.id = t.created_by
	left join users uu on uu.id = t.updated_by`

var documentSorts = map[string]string{
	"id": "t.id", "title": "lower(t.title)", "created_at": "t.created_at", "updated_at": "t.updated_at",
	"client_name": "c.name", "folder_name": "fo.name",
}

func (m *module) listDocuments(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	f.archived(r)
	if err := f.clientScope(r); err != nil {
		return err
	}
	if r.URL.Query().Get("folder_id") == "none" {
		f.raw("t.folder_id is null")
	} else if err := f.ids(r, "folder_id", "t.folder_id"); err != nil {
		return err
	}
	if template, ok, err := qBool(r, "is_template"); err != nil {
		return err
	} else if ok {
		f.add("t.is_template = ?", template)
	}
	f.search(r, "t.title", "t.content")
	f.access(r, "t.client_id", true)
	list, err := m.page(r, documentListCols, documentFrom, f, orderBy(r, documentSorts, "lower(t.title), t.id"))
	if err != nil {
		return err
	}
	httpx.OK(w, list)
	return nil
}

func (m *module) documentRow(ctx context.Context, id int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, "select "+documentMeta+", t.content"+documentFrom+" where t.id = $1", id)
	return row, notFound(err, "document")
}

func (m *module) writeDocument(w http.ResponseWriter, r *http.Request, status int, id int64) error {
	row, err := m.documentRow(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.JSON(w, status, row)
	return nil
}

func (m *module) getDocument(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	return m.writeDocument(w, r, http.StatusOK, id)
}

// checkDocumentFolder verifies the folder is a document folder of the same scope (same client, or both global).
func checkDocumentFolder(ctx context.Context, db dbtx, folderID, clientID *int64) error {
	if folderID == nil {
		return nil
	}
	var kind string
	var folderClient *int64
	err := db.QueryRow(ctx, `select kind, client_id from folders where id = $1`, *folderID).Scan(&kind, &folderClient)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.BadRequest("folder_id does not exist")
	}
	if err != nil {
		return err
	}
	if kind != "document" {
		return httpx.BadRequest("folder_id must refer to a document folder, not a file folder")
	}
	if !sameID(folderClient, clientID) {
		return httpx.BadRequest("folder_id belongs to a different client")
	}
	return nil
}

func (m *module) createDocument(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	title, content, template, portal := in.text("title"), in.str("content"), in.flag("is_template"), in.flag("portal_visible")
	clientID, folderID := in.id("client_id"), in.id("folder_id")
	if in.err != nil {
		return in.err
	}
	if title == nil {
		return httpx.BadRequest("title is required")
	}
	// A technician limited to selected clients may read global articles but not create them: a global article with
	// portal_visible is shown in every client's portal.
	if err := access.Allowed(r, clientID, false); err != nil {
		return err
	}
	if clientID != nil {
		if err := clientExists(ctx, m.a.DB, *clientID); err != nil {
			return err
		}
	}
	if err := checkDocumentFolder(ctx, m.a.DB, folderID, clientID); err != nil {
		return err
	}
	var id int64
	err = m.a.DB.QueryRow(ctx, `insert into documents(client_id, folder_id, title, content, is_template, portal_visible, created_by, updated_by)
		values($1, $2, $3, $4, $5, $7, $6, $6) returning id`, clientID, folderID, *title, content, template, u.ID, portal).Scan(&id)
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "document", id, deref(clientID), *title)
	return m.writeDocument(w, r, http.StatusCreated, id)
}

// documentState is the current revision of a document, read under a row lock.
type documentState struct {
	clientID       *int64
	title, content string
}

func lockDocument(ctx context.Context, tx pgx.Tx, id int64) (*documentState, error) {
	d := &documentState{}
	err := tx.QueryRow(ctx, `select client_id, title, content from documents where id = $1 for update`, id).
		Scan(&d.clientID, &d.title, &d.content)
	return d, notFound(err, "document")
}

// saveRevision writes a new title/content, first copying the revision it replaces into document_versions. The
// version keeps the author and time of the revision it preserves, not of the edit that replaced it.
func saveRevision(ctx context.Context, tx pgx.Tx, id int64, d *documentState, title, content string, set *setter, userID int64) error {
	if title != d.title || content != d.content {
		if _, err := tx.Exec(ctx, `insert into document_versions(document_id, title, content, created_by, created_at)
			select id, title, content, coalesce(updated_by, created_by), updated_at from documents where id = $1`, id); err != nil {
			return err
		}
		set.set("title", title)
		set.set("content", content)
	}
	if set.empty() {
		return nil // nothing actually changed
	}
	set.set("updated_by", userID)
	set.raw("updated_at = now()")
	return set.exec(ctx, tx, "documents", id)
}

func (m *module) updateDocument(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	if !in.has("title") && !in.has("content") && !in.has("folder_id") && !in.has("is_template") && !in.has("portal_visible") {
		return httpx.BadRequest("no fields provided")
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var d *documentState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if d, err = lockDocument(ctx, tx, id); err != nil {
			return err
		}
		set := &setter{}
		title, content := d.title, d.content
		if in.has("title") {
			t := in.text("title")
			if t == nil && in.err == nil {
				return httpx.BadRequest("title cannot be empty")
			}
			if t != nil {
				title = *t
			}
		}
		if in.has("content") {
			content = in.str("content")
		}
		if in.has("is_template") {
			set.set("is_template", in.flag("is_template"))
		}
		if in.has("portal_visible") {
			set.set("portal_visible", in.flag("portal_visible"))
		}
		if in.has("folder_id") {
			folderID := in.id("folder_id")
			if in.err == nil {
				if err := checkDocumentFolder(ctx, tx, folderID, d.clientID); err != nil {
					return err
				}
			}
			set.set("folder_id", folderID)
		}
		if in.err != nil {
			return in.err
		}
		return saveRevision(ctx, tx, id, d, title, content, set, u.ID)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "document", id, deref(d.clientID), d.title)
	return m.writeDocument(w, r, http.StatusOK, id)
}

func (m *module) deleteDocument(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var title string
	var clientID *int64
	if err := m.a.DB.QueryRow(ctx, `select title, client_id from documents where id = $1`, id).Scan(&title, &clientID); err != nil {
		return notFound(err, "document")
	}
	action, sql := "archive", `update documents set archived_at = coalesce(archived_at, now()) where id = $1`
	if r.URL.Query().Get("permanent") == "1" {
		action, sql = "delete", `delete from documents where id = $1`
	}
	if _, err := m.a.DB.Exec(ctx, sql, id); err != nil {
		return err
	}
	m.a.Audit(r, action, "document", id, deref(clientID), title)
	httpx.OK(w, map[string]any{"ok": true, "action": action})
	return nil
}

func (m *module) restoreDocument(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var title string
	var clientID *int64
	err = m.a.DB.QueryRow(r.Context(), `update documents set archived_at = null where id = $1 returning title, client_id`, id).Scan(&title, &clientID)
	if err != nil {
		return notFound(err, "document")
	}
	m.a.Audit(r, "restore", "document", id, deref(clientID), title)
	return m.writeDocument(w, r, http.StatusOK, id)
}

// ---------------------------------------------------------------- versions

const versionCols = `select v.id, v.document_id, v.title, v.created_by, u.name as created_by_name, v.created_at,
	length(v.content) as size`

const versionFrom = ` from document_versions v left join users u on u.id = v.created_by`

func (m *module) listDocumentVersions(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if _, found, err := clientOf(r.Context(), m.a.DB, "documents", id); err != nil {
		return err
	} else if !found {
		return httpx.NotFound("document")
	}
	items, err := m.a.QueryMaps(r.Context(), versionCols+versionFrom+" where v.document_id = $1 order by v.created_at desc, v.id desc", id)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func (m *module) getDocumentVersion(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	versionID, err := httpx.ID(r, "versionId")
	if err != nil {
		return err
	}
	row, err := m.a.QueryMap(r.Context(), versionCols+", v.content"+versionFrom+" where v.id = $1 and v.document_id = $2", versionID, id)
	if err != nil {
		return notFound(err, "document version")
	}
	httpx.OK(w, row)
	return nil
}

// restoreDocumentVersion makes an old revision current again; the revision it replaces becomes a version itself.
func (m *module) restoreDocumentVersion(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	versionID, err := httpx.ID(r, "versionId")
	if err != nil {
		return err
	}
	ctx, u := r.Context(), auth.From(r.Context())
	var d *documentState
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if d, err = lockDocument(ctx, tx, id); err != nil {
			return err
		}
		var title, content string
		err := tx.QueryRow(ctx, `select title, content from document_versions where id = $1 and document_id = $2`, versionID, id).Scan(&title, &content)
		if err != nil {
			return notFound(err, "document version")
		}
		return saveRevision(ctx, tx, id, d, title, content, &setter{}, u.ID)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "document", id, deref(d.clientID), "Restored an earlier version of "+d.title)
	return m.writeDocument(w, r, http.StatusOK, id)
}
