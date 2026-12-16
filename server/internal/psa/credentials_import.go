package psa

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/psa/credimport"
)

// Importing credentials from a password manager's or browser's export. The technician uploads the file twice: once
// for a preview (no secrets in the answer) and once with the rows to import. The file is read in memory and parsed;
// it is never written to disk, stored, or logged, and only counts reach the audit log.

const importFieldMax = 256 << 10 // a form field other than the file (the row list)

var errImportTooLarge = &httpx.Error{Status: http.StatusRequestEntityTooLarge, Code: "too_large",
	Message: fmt.Sprintf("the file is larger than %d MiB", credimport.MaxFileBytes>>20)}

type importForm struct {
	clientID    int64
	format      string
	filename    string
	data        []byte
	rows        []int
	rowsSent    bool
	duplicates  string
	fingerprint string
}

// forget clears the file's bytes once the request is done with them.
func (f *importForm) forget() {
	if f != nil {
		clear(f.data)
	}
}

// readImportForm reads the multipart form. The file stays in memory: the multipart reader never spools it to disk.
func readImportForm(w http.ResponseWriter, r *http.Request) (*importForm, error) {
	r.Body = http.MaxBytesReader(w, r.Body, credimport.MaxFileBytes+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, httpx.BadRequest(`expected a multipart/form-data upload with a "file" part`)
	}
	f := &importForm{}
	sent, form := false, map[string]string{}
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return f, importUploadError(err)
		}
		if part.FormName() == "file" {
			if sent {
				return f, httpx.BadRequest("upload one file")
			}
			sent, f.filename = true, part.FileName()
			if f.data, err = io.ReadAll(io.LimitReader(part, credimport.MaxFileBytes+1)); err != nil {
				return f, importUploadError(err)
			}
			if len(f.data) > credimport.MaxFileBytes {
				return f, errImportTooLarge
			}
			continue
		}
		value, err := io.ReadAll(io.LimitReader(part, importFieldMax+1))
		if err != nil {
			return f, importUploadError(err)
		}
		if len(value) > importFieldMax {
			return f, httpx.BadRequest(part.FormName() + " is too long")
		}
		form[part.FormName()] = strings.TrimSpace(string(value))
	}
	if !sent {
		return f, httpx.BadRequest(`a "file" part is required`)
	}
	if f.clientID, err = strconv.ParseInt(form["client_id"], 10, 64); err != nil || f.clientID <= 0 {
		return f, httpx.BadRequest("client_id is required")
	}
	f.format, f.fingerprint = form["format"], form["fingerprint"]
	switch f.duplicates = form["duplicates"]; f.duplicates {
	case "":
		f.duplicates = "skip"
	case "skip", "import":
	default:
		return f, httpx.BadRequest(`duplicates must be "skip" or "import"`)
	}
	if v, ok := form["rows"]; ok {
		f.rowsSent = true
		if err := json.Unmarshal([]byte(v), &f.rows); err != nil {
			return f, httpx.BadRequest("rows must be a JSON array of row numbers")
		}
	}
	return f, nil
}

func importUploadError(err error) error {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return errImportTooLarge
	}
	return httpx.BadRequest("could not read the upload")
}

// importRow is a preview row: what the record is, never its secrets.
type importRow struct {
	Index       int        `json:"index"`
	Kind        string     `json:"kind"`
	Name        string     `json:"name"`
	Username    string     `json:"username"`
	URI         string     `json:"uri"`
	Folder      string     `json:"folder"`
	HasPassword bool       `json:"has_password"`
	HasOTP      bool       `json:"has_otp_secret"`
	HasNotes    bool       `json:"has_notes"`
	Fields      int        `json:"fields"`
	Suggested   bool       `json:"suggested"`
	Reason      *string    `json:"reason"`
	Warnings    []string   `json:"warnings"`
	Duplicate   *importDup `json:"duplicate"`
}

type importDup struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

type importPlan struct {
	res         *credimport.Result
	rows        []importRow
	fingerprint string
	duplicates  int
}

// planImport parses the file for a client the technician may use and marks likely duplicates of the client's
// active credentials.
func (m *module) planImport(ctx context.Context, r *http.Request, f *importForm) (*importPlan, error) {
	if err := access.Allowed(r, &f.clientID, false); err != nil {
		return nil, err // a multipart body is not checked by the access middleware
	}
	if err := clientExists(ctx, m.a.DB, f.clientID); err != nil {
		return nil, err
	}
	res, err := credimport.Parse(f.data, f.filename, f.format)
	if err != nil {
		var pe *credimport.Error
		if errors.As(err, &pe) {
			return nil, httpx.BadRequest(pe.Error())
		}
		return nil, err
	}
	p := &importPlan{res: res, rows: make([]importRow, len(res.Entries))}
	for i, e := range res.Entries {
		row := importRow{Index: i, Kind: e.Kind, Name: e.Name, Username: e.Username, URI: e.URI, Folder: e.Folder,
			HasPassword: e.Password != "", HasOTP: e.OTP != "", HasNotes: e.Notes != "", Fields: e.Fields, Suggested: e.Suggested,
			Warnings: e.Warnings}
		if row.Warnings == nil {
			row.Warnings = []string{}
		}
		if e.Reason != "" {
			reason := e.Reason
			row.Reason = &reason
		}
		p.rows[i] = row
	}
	// The fingerprint covers what the preview showed, so the import can tell that it got the same file back. It is
	// taken before duplicates are marked: a credential added in between changes those, not the file.
	sum, err := json.Marshal(struct {
		Format string      `json:"format"`
		Rows   []importRow `json:"rows"`
	}{res.Format, p.rows})
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(sum)
	p.fingerprint = hex.EncodeToString(h[:])

	// Usernames are sealed: comparing them answers "does this client have a login for this username?", so only for
	// technicians who may reveal them. Others get duplicates by name or host alone.
	dups, err := m.existingCredentials(ctx, f.clientID, auth.From(ctx).Can("credentials.reveal"))
	if err != nil {
		return nil, err
	}
	for i := range p.rows {
		if d := dups.match(p.rows[i].Name, p.rows[i].Username, p.rows[i].URI); d != nil {
			p.rows[i].Duplicate = d
			p.duplicates++
		}
	}
	return p, nil
}

// dupIndex finds likely duplicates: the same username (both may be empty) and either the same name or the same
// host, compared without case. Without usernames, the same name or host is enough.
type dupIndex struct {
	byName    map[string]*importDup
	byHost    map[string]*importDup
	usernames bool
}

func dupKey(a, user string) string {
	return strings.ToLower(strings.TrimSpace(a)) + "\x00" + strings.ToLower(strings.TrimSpace(user))
}

func (d *dupIndex) match(name, user, uri string) *importDup {
	if !d.usernames {
		user = ""
	}
	if dup := d.byName[dupKey(name, user)]; dup != nil {
		return dup
	}
	if host := credimport.HostOf(uri); host != "" {
		return d.byHost[dupKey(host, user)]
	}
	return nil
}

// existingCredentials indexes the client's active credentials. Usernames are sealed; with usernames they are opened
// here to be compared and go nowhere else.
func (m *module) existingCredentials(ctx context.Context, clientID int64, usernames bool) (*dupIndex, error) {
	rows, err := m.a.DB.Query(ctx, `select id, name, coalesce(uri, ''), username_enc from credentials
		where client_id = $1 and archived_at is null order by id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	d := &dupIndex{byName: map[string]*importDup{}, byHost: map[string]*importDup{}, usernames: usernames}
	for rows.Next() {
		var id int64
		var name, uri string
		var sealed []byte
		if err := rows.Scan(&id, &name, &uri, &sealed); err != nil {
			return nil, err
		}
		user := ""
		if usernames {
			if user, err = m.a.Vault.Open(sealed); err != nil {
				return nil, err
			}
		}
		ref := &importDup{ID: id, Name: name}
		if k := dupKey(name, user); d.byName[k] == nil {
			d.byName[k] = ref
		}
		if host := credimport.HostOf(uri); host != "" {
			if k := dupKey(host, user); d.byHost[k] == nil {
				d.byHost[k] = ref
			}
		}
	}
	return d, rows.Err()
}

func (m *module) previewCredentialImport(w http.ResponseWriter, r *http.Request) error {
	f, err := readImportForm(w, r)
	defer f.forget()
	if err != nil {
		return err
	}
	p, err := m.planImport(r.Context(), r, f)
	if err != nil {
		return err
	}
	warnings := p.res.Warnings
	if warnings == nil {
		warnings = []string{}
	}
	httpx.OK(w, map[string]any{
		"format": p.res.Format, "format_label": p.res.Label, "items": p.rows, "total": len(p.rows),
		"duplicates": p.duplicates, "ignored": p.res.Ignored, "warnings": warnings, "fingerprint": p.fingerprint,
	})
	return nil
}

func (m *module) importCredentials(w http.ResponseWriter, r *http.Request) error {
	f, err := readImportForm(w, r)
	defer f.forget()
	if err != nil {
		return err
	}
	if !f.rowsSent {
		return httpx.BadRequest("rows is required: the row numbers from the preview to import")
	}
	if f.format == "" || f.format == "auto" {
		return httpx.BadRequest("format is required: send the format the preview detected")
	}
	ctx := r.Context()
	p, err := m.planImport(ctx, r, f)
	if err != nil {
		return err
	}
	if f.fingerprint != p.fingerprint {
		return httpx.Conflict("the file is not the one that was previewed; preview it again")
	}
	chosen := make([]bool, len(p.rows))
	for _, i := range f.rows {
		if i < 0 || i >= len(p.rows) {
			return httpx.BadRequest("rows has a row number the file does not have")
		}
		if chosen[i] {
			return httpx.BadRequest("rows lists a row twice")
		}
		chosen[i] = true
	}

	now := time.Now()
	var copyRows [][]any
	skipped := 0
	for i, e := range p.res.Entries {
		if !chosen[i] {
			continue
		}
		if p.rows[i].Duplicate != nil && f.duplicates == "skip" {
			skipped++
			continue
		}
		sealed := make([][]byte, 4)
		for j, plain := range []string{e.Username, e.Password, e.OTP, e.Notes} {
			if sealed[j], err = m.a.Vault.Seal(plain); err != nil {
				return err
			}
		}
		var changed *time.Time
		if e.Password != "" {
			changed = &now
			if e.PasswordChanged != nil {
				changed = e.PasswordChanged
			}
		}
		copyRows = append(copyRows, []any{f.clientID, e.Name, nullText(e.Folder), nullText(e.URI),
			sealed[0], sealed[1], sealed[2], sealed[3], changed})
	}
	if len(copyRows) > 0 {
		err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			_, err := tx.CopyFrom(ctx, pgx.Identifier{"credentials"},
				[]string{"client_id", "name", "description", "uri", "username_enc", "password_enc", "otp_secret_enc", "notes_enc", "password_changed_at"},
				pgx.CopyFromRows(copyRows))
			return err
		})
		if err != nil {
			return err
		}
	}
	notSelected := len(p.rows) - len(f.rows)
	summary := fmt.Sprintf("Imported %s from %s", plural(len(copyRows), "credential"), p.res.Label)
	if skipped > 0 {
		summary += fmt.Sprintf("; skipped %s", plural(skipped, "likely duplicate"))
	}
	if notSelected > 0 {
		summary += fmt.Sprintf("; %d not selected", notSelected)
	}
	m.a.AuditMeta(r, "import", "credential", nil, f.clientID, summary, map[string]any{
		"format": p.res.Format, "imported": len(copyRows), "skipped_duplicates": skipped, "not_selected": notSelected, "records": len(p.rows),
	})
	httpx.OK(w, map[string]any{"imported": len(copyRows), "skipped_duplicates": skipped, "not_selected": notSelected})
	return nil
}

func nullText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}
