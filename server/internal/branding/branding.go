// Package branding serves the company logo and the editable email templates (Administration > Settings > Company
// and Administration > Email templates). Rendering and the template list are in internal/mail.
package branding

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

type module struct {
	a *app.App
	// logo caches the served logo by its hash: the public route is unauthenticated, so each request costs one
	// small query instead of reading the whole image out of the database.
	logo atomic.Pointer[app.Logo]
}

// Mount registers the routes. The logo itself is public (the sign-in page, the client portal, and the invoice and
// quote pages show it); everything else is for administrators.
func Mount(api, priv chi.Router, a *app.App) {
	m := &module{a: a}
	api.Get("/public/branding/logo", httpx.H(m.serveLogo))
	priv.Get("/branding", httpx.H(m.getBranding))
	admin := priv.With(auth.RequireAdmin)
	admin.Post("/branding/logo", httpx.H(m.uploadLogo))
	admin.Delete("/branding/logo", httpx.H(m.deleteLogo))
	admin.Get("/email-templates", httpx.H(m.listTemplates))
	admin.Get("/email-templates/{key}", httpx.H(m.getTemplate))
	admin.Put("/email-templates/{key}", httpx.H(m.putTemplate))
	admin.Delete("/email-templates/{key}", httpx.H(m.resetTemplate))
	admin.Post("/email-templates/{key}/preview", httpx.H(m.previewTemplate))
}

// ---------------------------------------------------------------- logo

// GET /public/branding/logo. With ?v= matching the current logo the response is cacheable for a year (the URL
// changes with the logo); without it, for five minutes.
func (m *module) serveLogo(w http.ResponseWriter, r *http.Request) error {
	var sha string
	err := m.a.DB.QueryRow(r.Context(), `select sha256 from brand_assets where name = 'logo'`).Scan(&sha)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("logo")
	}
	if err != nil {
		return err
	}
	etag := `"` + sha[:min(32, len(sha))] + `"`
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("ETag", etag)
	// Cache for a year only under the versioned URL LogoURL hands out (the URL changes with the logo).
	if v := r.URL.Query().Get("v"); len(v) >= 12 && strings.HasPrefix(sha, v) {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "public, max-age=300")
	}
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	logo := m.logo.Load()
	if logo == nil || logo.SHA256 != sha {
		if logo, err = m.a.Logo(r.Context()); err != nil {
			return err
		}
		if logo == nil {
			return httpx.NotFound("logo")
		}
		m.logo.Store(logo)
	}
	h.Set("Content-Type", logo.Mime)
	h.Set("Content-Length", strconv.Itoa(len(logo.Data)))
	_, _ = w.Write(logo.Data)
	return nil
}

func (m *module) branding(r *http.Request) (map[string]any, error) {
	return m.a.QueryMap(r.Context(), `select b.mime, b.width, b.height, length(b.data) as size, b.updated_at, u.name as updated_by
		from brand_assets b left join users u on u.id = b.updated_by where b.name = 'logo'`)
}

// GET /branding
func (m *module) getBranding(w http.ResponseWriter, r *http.Request) error {
	logo, err := m.branding(r)
	if errors.Is(err, pgx.ErrNoRows) {
		logo, err = nil, nil
	}
	if err != nil {
		return err
	}
	out := map[string]any{"logo": nil, "logo_url": nil}
	if logo != nil {
		out["logo"] = logo
		out["logo_url"] = m.a.LogoURL(r.Context())
	}
	httpx.OK(w, out)
	return nil
}

// POST /branding/logo (multipart, field "file")
func (m *module) uploadLogo(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, MaxLogoBytes+64<<10)
	if err := r.ParseMultipartForm(2 << 20); err != nil {
		return httpx.BadRequest("upload one image of at most 1 MB")
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		return httpx.BadRequest("choose an image to upload")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxLogoBytes+1))
	if err != nil {
		return httpx.BadRequest("could not read the upload")
	}
	mime, clean, width, height, err := ValidateLogo(data)
	if err != nil {
		return httpx.BadRequest(err.Error())
	}
	sum := sha256.Sum256(clean)
	var uid *int64
	if u := auth.From(r.Context()); u != nil {
		uid = &u.ID
	}
	if _, err := m.a.DB.Exec(r.Context(), `insert into brand_assets (name, mime, data, sha256, width, height, updated_at, updated_by)
		values ('logo', $1, $2, $3, $4, $5, now(), $6)
		on conflict (name) do update set mime = excluded.mime, data = excluded.data, sha256 = excluded.sha256, width = excluded.width,
			height = excluded.height, updated_at = now(), updated_by = excluded.updated_by`,
		mime, clean, hex.EncodeToString(sum[:]), width, height, uid); err != nil {
		return err
	}
	m.a.Audit(r, "update", "setting", "logo", 0, "Uploaded a company logo")
	return m.getBranding(w, r)
}

// DELETE /branding/logo
func (m *module) deleteLogo(w http.ResponseWriter, r *http.Request) error {
	tag, err := m.a.DB.Exec(r.Context(), `delete from brand_assets where name = 'logo'`)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		m.a.Audit(r, "delete", "setting", "logo", 0, "Removed the company logo")
	}
	return m.getBranding(w, r)
}

// ---------------------------------------------------------------- email templates

// GET /email-templates
func (m *module) listTemplates(w http.ResponseWriter, r *http.Request) error {
	rows, err := m.a.QueryMaps(r.Context(), `select t.key, t.updated_at, u.name as updated_by
		from email_templates t left join users u on u.id = t.updated_by`)
	if err != nil {
		return err
	}
	edited := map[string]map[string]any{}
	for _, row := range rows {
		k, _ := row["key"].(string)
		edited[k] = row
	}
	items := make([]map[string]any, 0, len(mail.Templates))
	for _, t := range mail.Templates {
		item := map[string]any{"key": t.Key, "name": t.Name, "group": t.Group, "description": t.Description, "customized": false,
			"updated_at": nil, "updated_by": nil}
		if e, ok := edited[t.Key]; ok {
			item["customized"], item["updated_at"], item["updated_by"] = true, e["updated_at"], e["updated_by"]
		}
		items = append(items, item)
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func templateFor(r *http.Request) (*mail.Template, error) {
	t, ok := mail.TemplateByKey(chi.URLParam(r, "key"))
	if !ok {
		return nil, httpx.NotFound("email template")
	}
	return t, nil
}

// GET /email-templates/{key}
func (m *module) getTemplate(w http.ResponseWriter, r *http.Request) error {
	t, err := templateFor(r)
	if err != nil {
		return err
	}
	subject, body, edited, err := mail.Stored(r.Context(), m.a, t.Key)
	if err != nil {
		return err
	}
	if !edited {
		subject, body = t.Subject, t.Body
	}
	var updatedAt *time.Time
	var updatedBy *string
	if edited {
		_ = m.a.DB.QueryRow(r.Context(), `select t.updated_at, u.name from email_templates t left join users u on u.id = t.updated_by where t.key = $1`,
			t.Key).Scan(&updatedAt, &updatedBy)
	}
	required := t.Required
	if required == nil {
		required = []string{}
	}
	httpx.OK(w, map[string]any{
		"key": t.Key, "name": t.Name, "group": t.Group, "description": t.Description,
		"subject": subject, "body": body, "default_subject": t.Subject, "default_body": t.Body, "customized": edited,
		"placeholders": t.Placeholders, "company_placeholders": mail.CompanyPlaceholders, "required": required,
		"reply_marker": t.ReplyMarker, "ticket_tag": t.TicketTag, "updated_at": updatedAt, "updated_by": updatedBy,
		"max_subject": mail.MaxSubjectLen, "max_body": mail.MaxBodyLen,
	})
	return nil
}

type templateInput struct {
	Subject string `json:"subject"`
	Body    string `json:"body"`
}

func decodeTemplate(r *http.Request, t *mail.Template) (templateInput, error) {
	var in templateInput
	if err := httpx.Decode(r, &in); err != nil {
		return in, err
	}
	in.Subject = strings.TrimSpace(in.Subject)
	in.Body = strings.ReplaceAll(in.Body, "\r\n", "\n")
	if err := t.Validate(in.Subject, in.Body); err != nil {
		return in, httpx.BadRequest(err.Error())
	}
	return in, nil
}

// PUT /email-templates/{key}. Saving the default wording removes the edited version.
func (m *module) putTemplate(w http.ResponseWriter, r *http.Request) error {
	t, err := templateFor(r)
	if err != nil {
		return err
	}
	in, err := decodeTemplate(r, t)
	if err != nil {
		return err
	}
	if in.Subject == t.Subject && in.Body == t.Body {
		return m.resetTemplate(w, r)
	}
	var uid *int64
	if u := auth.From(r.Context()); u != nil {
		uid = &u.ID
	}
	if _, err := m.a.DB.Exec(r.Context(), `insert into email_templates (key, subject, body, updated_at, updated_by) values ($1, $2, $3, now(), $4)
		on conflict (key) do update set subject = excluded.subject, body = excluded.body, updated_at = now(), updated_by = excluded.updated_by`,
		t.Key, in.Subject, in.Body, uid); err != nil {
		return err
	}
	m.a.Audit(r, "update", "email_template", t.Key, 0, "Edited the "+t.Name+" email template")
	return m.getTemplate(w, r)
}

// DELETE /email-templates/{key}: back to the default wording.
func (m *module) resetTemplate(w http.ResponseWriter, r *http.Request) error {
	t, err := templateFor(r)
	if err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(r.Context(), `delete from email_templates where key = $1`, t.Key)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		m.a.Audit(r, "update", "email_template", t.Key, 0, "Reset the "+t.Name+" email template to the default")
	}
	return m.getTemplate(w, r)
}

// POST /email-templates/{key}/preview renders an unsaved subject and body with sample values. html is set only
// when a logo is uploaded, since only then does email get an HTML part.
func (m *module) previewTemplate(w http.ResponseWriter, r *http.Request) error {
	t, err := templateFor(r)
	if err != nil {
		return err
	}
	in, err := decodeTemplate(r, t)
	if err != nil {
		return err
	}
	vars := t.SampleValues()
	for k, v := range mail.CompanyValues(r.Context(), m.a) {
		if v != "" {
			vars[k] = v
		}
	}
	subject, body, err := t.Apply(in.Subject, in.Body, vars)
	if err != nil {
		return httpx.BadRequest(err.Error())
	}
	out := map[string]any{"subject": subject, "text": body, "html": nil}
	if logoURL := m.a.LogoURL(r.Context()); logoURL != "" {
		out["html"] = mail.HTMLLayout(mail.TextToHTML(body), logoURL, vars["company_name"])
	}
	httpx.OK(w, out)
	return nil
}
