package rmm

// Policy templates (docs/api/rmm.md "Policy templates"): the administrative templates (.admx with their .adml language
// files) that administrators import, so that technicians can pick Group Policy settings by name in a configuration
// (type group_policy, configurations_grouppolicy.go). The files are in the database; the settings they define are in
// memory, because checking a configuration's settings has no database at hand and because searching them is quicker there.

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/admx"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// The limits of an import. Windows' own templates are about 450 files and 8 MB.
const (
	policyUploadMax   = 64 << 20  // the request
	policyFileMax     = 8 << 20   // one .admx or .adml file, uncompressed
	policyTotalMax    = 128 << 20 // everything read from one upload, uncompressed
	policyFilesMax    = 1000      // .admx files in one upload
	policyEntriesMax  = 20000     // entries of a .zip, read or not
	policyStoredMax   = 2000      // templates kept
	policyProblemsMax = 200       // unusable settings listed for a template
)

// policyCatalogState is the parsed templates and the state of the table they come from.
type policyCatalogState struct {
	stamp   string
	catalog *admx.Catalog
}

var (
	policyCatalogNow  atomic.Pointer[policyCatalogState]
	policyCatalogLoad sync.Mutex
)

// policyCatalog is the catalog as last loaded (empty before that), for the checks of settings, which have no database.
func policyCatalog() *admx.Catalog {
	if s := policyCatalogNow.Load(); s != nil {
		return s.catalog
	}
	return admx.Build(nil)
}

// freshPolicyCatalog is the catalog as the database has it now: it is loaded again when a template was imported or
// removed, here or through another server.
func (m *module) freshPolicyCatalog(ctx context.Context) (*admx.Catalog, error) {
	stamp := func() (s string, err error) {
		err = m.a.DB.QueryRow(ctx, `select coalesce(max(id), 0) || '/' || count(*) from policy_templates`).Scan(&s)
		return s, err
	}
	now, err := stamp()
	if err != nil {
		return nil, err
	}
	if s := policyCatalogNow.Load(); s != nil && s.stamp == now {
		return s.catalog, nil
	}
	policyCatalogLoad.Lock()
	defer policyCatalogLoad.Unlock()
	if now, err = stamp(); err != nil {
		return nil, err
	}
	if s := policyCatalogNow.Load(); s != nil && s.stamp == now {
		return s.catalog, nil
	}
	rows, err := m.a.DB.Query(ctx, `select file_name, admx, adml from policy_templates order by id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var files []*admx.File
	for rows.Next() {
		var name string
		var x, l []byte
		if err := rows.Scan(&name, &x, &l); err != nil {
			return nil, err
		}
		f, err := parseStoredTemplate(x, l)
		if err != nil {
			slog.Error("read policy template", "file", name, "err", err)
			continue
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s := &policyCatalogState{stamp: now, catalog: admx.Build(files)}
	policyCatalogNow.Store(s)
	return s.catalog, nil
}

func parseStoredTemplate(x, l []byte) (*admx.File, error) {
	x, err := gunzip(x)
	if err != nil {
		return nil, err
	}
	if l, err = gunzip(l); err != nil {
		return nil, err
	}
	return admx.Parse(x, l)
}

func gunzip(b []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(r, policyFileMax))
}

func gzipped(b []byte) []byte {
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	_, _ = w.Write(b) // a bytes.Buffer takes everything
	_ = w.Close()
	return out.Bytes()
}

// loadPolicyTemplates reads the templates at startup, so that the first search does not wait for them.
func (m *module) loadPolicyTemplates() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if _, err := m.freshPolicyCatalog(ctx); err != nil {
		slog.Error("load policy templates", "err", err)
	}
}

// withPolicyCatalog has requests that may check a configuration's settings use the current templates.
func (m *module) withPolicyCatalog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			if _, err := m.freshPolicyCatalog(r.Context()); err != nil {
				httpx.Fail(w, r, err)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// mountPolicyTemplates registers the routes. Every technician who sees configurations may search; importing and
// removing are for administrators (see also internal/access).
func (m *module) mountPolicyTemplates(r chi.Router) {
	h := httpx.H
	admin := r.With(auth.RequireAdmin)
	r.Get("/", h(m.listPolicyTemplates))
	r.Get("/settings", h(m.searchPolicySettings))
	r.Get("/setting", h(m.getPolicySetting))
	admin.Post("/", h(m.importPolicyTemplates))
	admin.Delete("/{id}", h(m.deletePolicyTemplate))
}

// GET /rmm/policy-templates: the imported files.
func (m *module) listPolicyTemplates(w http.ResponseWriter, r *http.Request) error {
	order, ok := map[string]string{"": "lower(t.file_name)", "file_name": "lower(t.file_name)", "-file_name": "lower(t.file_name) desc",
		"settings": "t.settings, lower(t.file_name)", "-settings": "t.settings desc, lower(t.file_name)",
		"imported_at": "t.imported_at, lower(t.file_name)", "-imported_at": "t.imported_at desc, lower(t.file_name)"}[r.URL.Query().Get("sort")]
	if !ok {
		return httpx.BadRequest("sort must be file_name, settings, or imported_at")
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	const cond = ` where $1 = '' or strpos(lower(t.file_name), lower($1)) > 0 or strpos(lower(t.namespace), lower($1)) > 0`
	var total, settings int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*), coalesce(sum(t.settings), 0) from policy_templates t`+cond, q).Scan(&total, &settings); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), `with used as (
			select lower(split_part(p->>'policy', '::', 1)) as namespace, count(distinct cp.configuration_id) as n
			from configuration_parts cp, jsonb_array_elements(cp.settings->'policies') p where cp.type = 'group_policy' group by 1)
		select t.id, t.file_name, t.namespace, t.language, t.size, t.settings, t.problems, t.imported_at, u.name as imported_by_name,
			coalesce(used.n, 0) as used_by_count
		from policy_templates t left join users u on u.id = t.imported_by left join used on used.namespace = lower(t.namespace)`+
		cond+` order by `+order+` limit $2 offset $3`, q, httpx.QInt(r, "limit", 50, 1, 500), httpx.QInt(r, "offset", 0, 0, 1<<30))
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"items": emptyIfNil(items), "total": total, "settings": settings})
	return nil
}

// policyRefused says for each hive a setting belongs to why no configuration may set it there.
func policyRefused(s *admx.Setting) map[string]policyRefusal {
	out := map[string]policyRefusal{}
	for _, hive := range []string{"machine", "user"} {
		if s.Class != hive && s.Class != "both" {
			continue
		}
		if r := settingRefusal(hive, s); r != nil {
			out[hive] = *r
		}
	}
	return out
}

// GET /rmm/policy-templates/settings: search the settings of all imported templates.
func (m *module) searchPolicySettings(w http.ResponseWriter, r *http.Request) error {
	v := r.URL.Query()
	q := admx.Query{Text: v.Get("q"), Class: v.Get("class"), Category: v.Get("category"),
		Limit: httpx.QInt(r, "limit", 50, 1, 200), Offset: httpx.QInt(r, "offset", 0, 0, 1<<30)}
	if q.Class != "" && q.Class != "machine" && q.Class != "user" {
		return httpx.BadRequest("class must be machine or user")
	}
	if runeLen(q.Text) > 200 {
		return httpx.BadRequest("q: at most 200 characters")
	}
	c, err := m.freshPolicyCatalog(r.Context())
	if err != nil {
		return err
	}
	found, total, categories := c.Search(q)
	items := make([]map[string]any, 0, len(found))
	for _, s := range found {
		items = append(items, map[string]any{"policy": s.Policy, "title": s.Title, "class": s.Class, "category": s.Category,
			"supported_on": s.SupportedOn, "refused": policyRefused(s)})
	}
	httpx.OK(w, map[string]any{"items": items, "total": total, "categories": categories, "settings": c.Len()})
	return nil
}

// GET /rmm/policy-templates/setting?policy=: one setting with its explanation, its options, and the values they write.
func (m *module) getPolicySetting(w http.ResponseWriter, r *http.Request) error {
	c, err := m.freshPolicyCatalog(r.Context())
	if err != nil {
		return err
	}
	s := c.Get(r.URL.Query().Get("policy"))
	if s == nil {
		return httpx.NotFound("setting")
	}
	httpx.OK(w, struct {
		*admx.Setting
		Refused map[string]policyRefusal `json:"refused"`
	}{s, policyRefused(s)})
	return nil
}

type policyImported struct {
	ID       int64          `json:"id"`
	FileName string         `json:"file_name"`
	Settings int            `json:"settings"`
	Problems []admx.Problem `json:"problems"`
	Replaced bool           `json:"replaced"`
}

// POST /rmm/policy-templates (multipart): .admx and .adml files, or a .zip of them. Each template is checked by itself:
// those that cannot be used come back with the reason, and the others are imported.
func (m *module) importPolicyTemplates(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, policyUploadMax)
	mr, err := r.MultipartReader()
	if err != nil {
		return httpx.BadRequest("expected a multipart/form-data upload of .admx and .adml files, or a .zip of them")
	}
	up := &policyUpload{}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return policyUploadError(err)
		}
		if part.FileName() == "" {
			continue
		}
		if err := up.add(part.FileName(), part); err != nil {
			return policyUploadError(err)
		}
	}
	templates, err := up.templates()
	if err != nil {
		return policyUploadError(err)
	}
	refused := up.refused

	var uid *int64
	if u := auth.From(ctx); u != nil && u.ID != 0 {
		uid = &u.ID
	}
	imported := []policyImported{}
	settings := 0
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// One import at a time: two would race for the same names.
		if _, err := tx.Exec(ctx, `lock table policy_templates in share row exclusive mode`); err != nil {
			return err
		}
		var stored int
		if err := tx.QueryRow(ctx, `select count(*) from policy_templates`).Scan(&stored); err != nil {
			return err
		}
		namespaces := map[string]string{}
		for _, t := range templates {
			x := t.admx
			if x == nil {
				// Only a language file came: it replaces the one of the template imported before.
				var gz []byte
				err := tx.QueryRow(ctx, `select admx from policy_templates where lower(file_name) = lower($1)`, t.name).Scan(&gz)
				if errors.Is(err, pgx.ErrNoRows) {
					refused = append(refused, policyRefusedFile{strings.TrimSuffix(t.name, ".admx") + ".adml",
						"no template of this name is imported; choose its .admx file too"})
					continue
				}
				if err != nil {
					return err
				}
				if x, err = gunzip(gz); err != nil {
					return err
				}
			}
			f, err := admx.Parse(x, t.adml)
			if err != nil {
				refused = append(refused, policyRefusedFile{t.name, err.Error()})
				continue
			}
			ns := strings.ToLower(f.Namespace)
			if other := namespaces[ns]; other != "" {
				refused = append(refused, policyRefusedFile{t.name, fmt.Sprintf("%s in this upload defines the same settings (namespace %s)", other, f.Namespace)})
				continue
			}
			problems := f.Problems
			if len(problems) > policyProblemsMax {
				problems = problems[:policyProblemsMax]
			}
			gone, err := tx.Exec(ctx, `delete from policy_templates where lower(file_name) = lower($1) or lower(namespace) = $2`, t.name, ns)
			if err != nil {
				return err
			}
			if stored += 1 - int(gone.RowsAffected()); stored > policyStoredMax {
				return httpx.BadRequest(fmt.Sprintf("at most %d templates can be kept; remove some first", policyStoredMax))
			}
			row := policyImported{FileName: t.name, Settings: len(f.Settings), Problems: emptyIfNil(problems), Replaced: gone.RowsAffected() > 0}
			listed, err := json.Marshal(row.Problems)
			if err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `insert into policy_templates(file_name, namespace, language, admx, adml, size, settings, problems, imported_by)
				values($1, $2, $3, $4, $5, $6, $7, $8::text::jsonb, $9) returning id`, t.name, f.Namespace, t.language, gzipped(x), gzipped(t.adml),
				len(x)+len(t.adml), row.Settings, string(listed), uid).Scan(&row.ID); err != nil {
				return err
			}
			namespaces[ns] = t.name
			imported, settings = append(imported, row), settings+row.Settings
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(imported) == 0 {
		return httpx.BadRequest(nothingImported(refused))
	}
	summary := fmt.Sprintf("Imported %d policy templates with %d settings", len(imported), settings)
	entity := any(nil)
	if len(imported) == 1 {
		entity = imported[0].ID
		summary = fmt.Sprintf("Imported the policy template %s with %d settings", imported[0].FileName, settings)
	}
	m.a.Audit(r, "import", "policy_template", entity, 0, summary)
	if _, err := m.freshPolicyCatalog(ctx); err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"imported": imported, "refused": emptyIfNil(refused), "settings": settings})
	return nil
}

// nothingImported is the message for an upload without a usable template: the first reasons.
func nothingImported(refused []policyRefusedFile) string {
	if len(refused) == 0 {
		return "the upload has no .admx files"
	}
	msg := "nothing was imported"
	for i, f := range refused {
		if i == 3 {
			return msg + fmt.Sprintf("; and %d more", len(refused)-i)
		}
		msg += "; " + f.FileName + ": " + f.Reason
	}
	return msg
}

func policyUploadError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return httpx.BadRequest(fmt.Sprintf("the upload is over the limit of %d MB", policyUploadMax>>20))
	}
	var he *httpx.Error
	if errors.As(err, &he) {
		return err
	}
	return httpx.BadRequest("the upload did not arrive whole; try again")
}

// DELETE /rmm/policy-templates/{id}. Configurations keep the values of the settings they took from it.
func (m *module) deletePolicyTemplate(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var name string
	if err := m.a.DB.QueryRow(r.Context(), `delete from policy_templates where id = $1 returning file_name`, id).Scan(&name); err != nil {
		return notFoundErr(err, "policy template")
	}
	m.a.Audit(r, "delete", "policy_template", strconv.FormatInt(id, 10), 0, "Removed the policy template "+name)
	if _, err := m.freshPolicyCatalog(r.Context()); err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
