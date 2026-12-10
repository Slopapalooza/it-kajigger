package psa

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/pquerna/otp/totp"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Stored credentials. The four secret fields are sealed with the vault and never leave the server except
// through the audited reveal and one-time-code endpoints.

func (m *module) credentialRoutes(r chi.Router) {
	r.Get("/", httpx.H(m.listCredentials))
	r.Post("/", httpx.H(m.createCredential))
	r.Get("/{id}", httpx.H(m.getCredential))
	r.Patch("/{id}", httpx.H(m.updateCredential))
	r.Delete("/{id}", httpx.H(m.deleteCredential))
	r.Post("/{id}/restore", httpx.H(m.restoreCredential))
	r.Post("/{id}/reveal", httpx.H(m.revealCredential))
	r.Get("/{id}/otp", httpx.H(m.credentialOTP))
}

// The sealed columns are deliberately not selected at all; only whether each one is set.
const credentialCols = `select t.id, t.client_id, t.name, t.description, t.uri, t.contact_id, t.vendor_id, t.device_id,
	t.netbox_object_type, t.netbox_object_id, t.important, t.password_changed_at, t.archived_at, t.created_at, t.updated_at,
	t.username_enc is not null as has_username, t.password_enc is not null as has_password,
	t.otp_secret_enc is not null as has_otp_secret, t.notes_enc is not null as has_notes,
	c.name as client_name, ct.name as contact_name, v.name as vendor_name, coalesce(d.display_name, d.hostname) as device_name`

const credentialFrom = ` from credentials t
	join clients c on c.id = t.client_id
	left join contacts ct on ct.id = t.contact_id
	left join vendors v on v.id = t.vendor_id
	left join devices d on d.id = t.device_id`

var credentialSorts = map[string]string{
	"id": "t.id", "name": "lower(t.name)", "created_at": "t.created_at", "updated_at": "t.updated_at",
	"password_changed_at": "t.password_changed_at", "client_name": "c.name", "important": "t.important",
}

var netboxTypeRE = regexp.MustCompile(`^[a-z_]+\.[a-z_]+$`)

func (m *module) listCredentials(w http.ResponseWriter, r *http.Request) error {
	q, f := r.URL.Query(), &filter{}
	f.archived(r)
	if err := f.ids(r, "client_id", "t.client_id", "device_id", "t.device_id", "contact_id", "t.contact_id",
		"vendor_id", "t.vendor_id", "netbox_object_id", "t.netbox_object_id"); err != nil {
		return err
	}
	if (q.Get("netbox_object_type") == "") != (q.Get("netbox_object_id") == "") {
		return httpx.BadRequest("netbox_object_type and netbox_object_id must be used together")
	}
	if v := q.Get("netbox_object_type"); v != "" {
		f.add("t.netbox_object_type = ?", v)
	}
	if important, ok, err := qBool(r, "important"); err != nil {
		return err
	} else if ok {
		f.add("t.important = ?", important)
	}
	f.search(r, "t.name", "t.description", "t.uri")
	f.access(r, "t.client_id", false)
	list, err := m.page(r, credentialCols, credentialFrom, f, orderBy(r, credentialSorts, "lower(t.name), t.id"))
	if err != nil {
		return err
	}
	httpx.OK(w, list)
	return nil
}

func (m *module) credentialRow(ctx context.Context, id int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, credentialCols+credentialFrom+" where t.id = $1", id)
	return row, notFound(err, "credential")
}

func (m *module) getCredential(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	row, err := m.credentialRow(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- writing

var credentialSecrets = []string{"username", "password", "otp_secret", "notes"}

// readSecrets returns the plaintext of each secret field present in the body. "" means "clear it".
func readSecrets(in *fields) map[string]string {
	out := map[string]string{}
	for _, k := range credentialSecrets {
		if !in.has(k) {
			continue
		}
		v := in.str(k)
		switch k {
		case "username":
			v = strings.TrimSpace(v)
		case "otp_secret":
			var ok bool
			if v, ok = normalizeOTPSecret(v); !ok {
				in.fail("otp_secret must be a base32 TOTP secret or an otpauth:// URI")
			}
		}
		out[k] = v
	}
	return out
}

// normalizeOTPSecret accepts a base32 secret (spaces and dashes allowed) or an otpauth:// URI.
func normalizeOTPSecret(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", true
	}
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false
		}
		s = u.Query().Get("secret")
	}
	s = strings.TrimRight(strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s)), "=")
	if s == "" {
		return "", false
	}
	_, err := totp.GenerateCode(s, time.Now())
	return s, err == nil
}

// readNetboxLink reads the optional NetBox object reference, which is a pair.
func readNetboxLink(in *fields) (objType *string, objID *int64) {
	objType, objID = in.text("netbox_object_type"), in.id("netbox_object_id")
	if (objType == nil) != (objID == nil) {
		in.fail("netbox_object_type and netbox_object_id must be sent together")
	} else if objType != nil && !netboxTypeRE.MatchString(*objType) {
		in.fail("netbox_object_type must look like dcim.device")
	}
	return objType, objID
}

func (m *module) checkCredentialRefs(ctx context.Context, clientID int64, contact, vendor, device *int64) error {
	if err := checkOwned(ctx, m.a.DB, "contacts", "contact_id", contact, clientID, false); err != nil {
		return err
	}
	if err := checkOwned(ctx, m.a.DB, "vendors", "vendor_id", vendor, clientID, true); err != nil {
		return err
	}
	return checkOwned(ctx, m.a.DB, "devices", "device_id", device, clientID, false)
}

func (m *module) createCredential(w http.ResponseWriter, r *http.Request) error {
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	clientID, name := in.id("client_id"), in.text("name")
	description, uri, important := in.text("description"), in.text("uri"), in.flag("important")
	contact, vendor, device := in.id("contact_id"), in.id("vendor_id"), in.id("device_id")
	netboxType, netboxID := readNetboxLink(in)
	secrets := readSecrets(in)
	switch {
	case in.err != nil:
		return in.err
	case clientID == nil:
		return httpx.BadRequest("client_id is required")
	case name == nil:
		return httpx.BadRequest("name is required")
	}
	if err := clientExists(ctx, m.a.DB, *clientID); err != nil {
		return err
	}
	if err := m.checkCredentialRefs(ctx, *clientID, contact, vendor, device); err != nil {
		return err
	}
	sealed := map[string][]byte{}
	for k, plain := range secrets {
		if sealed[k], err = m.a.Vault.Seal(plain); err != nil {
			return err
		}
	}
	var id int64
	err = m.a.DB.QueryRow(ctx, `insert into credentials(client_id, name, description, uri, username_enc, password_enc, otp_secret_enc,
			notes_enc, contact_id, vendor_id, device_id, netbox_object_type, netbox_object_id, important, password_changed_at)
		values($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, case when $6::bytea is not null then now() end)
		returning id`, *clientID, *name, description, uri, sealed["username"], sealed["password"], sealed["otp_secret"],
		sealed["notes"], contact, vendor, device, netboxType, netboxID, important).Scan(&id)
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "credential", id, *clientID, *name)
	row, err := m.credentialRow(ctx, id)
	if err != nil {
		return err
	}
	httpx.JSON(w, http.StatusCreated, row)
	return nil
}

func (m *module) updateCredential(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	in, err := decodeFields(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	var clientID int64
	var oldPassword []byte
	if err := m.a.DB.QueryRow(ctx, `select client_id, password_enc from credentials where id = $1`, id).Scan(&clientID, &oldPassword); err != nil {
		return notFound(err, "credential")
	}

	set := &setter{}
	if in.has("name") {
		name := in.text("name")
		if name == nil && in.err == nil {
			return httpx.BadRequest("name cannot be empty")
		}
		set.set("name", name)
	}
	for _, k := range []string{"description", "uri"} {
		if in.has(k) {
			set.set(k, in.text(k))
		}
	}
	if in.has("important") {
		set.set("important", in.flag("important"))
	}
	if in.has("netbox_object_type") || in.has("netbox_object_id") {
		netboxType, netboxID := readNetboxLink(in)
		set.set("netbox_object_type", netboxType)
		set.set("netbox_object_id", netboxID)
	}
	refs := map[string]*int64{}
	for _, k := range []string{"contact_id", "vendor_id", "device_id"} {
		if in.has(k) {
			refs[k] = in.id(k)
			set.set(k, refs[k])
		}
	}
	secrets := readSecrets(in)
	if in.err != nil {
		return in.err
	}
	if err := m.checkCredentialRefs(ctx, clientID, refs["contact_id"], refs["vendor_id"], refs["device_id"]); err != nil {
		return err
	}
	for _, k := range credentialSecrets {
		plain, present := secrets[k]
		if !present {
			continue
		}
		sealed, err := m.a.Vault.Seal(plain)
		if err != nil {
			return err
		}
		set.set(k+"_enc", sealed)
		if k == "password" {
			old, err := m.a.Vault.Open(oldPassword)
			if err != nil {
				return err
			}
			if plain != old && plain != "" {
				set.raw("password_changed_at = now()")
			} else if plain == "" {
				set.raw("password_changed_at = null")
			}
		}
	}
	if set.empty() {
		return httpx.BadRequest("no fields provided")
	}
	set.raw("updated_at = now()")
	if err := set.exec(ctx, m.a.DB, "credentials", id); err != nil {
		return err
	}
	row, err := m.credentialRow(ctx, id)
	if err != nil {
		return err
	}
	name, _ := row["name"].(string)
	m.a.Audit(r, "update", "credential", id, clientID, name)
	httpx.OK(w, row)
	return nil
}

func (m *module) deleteCredential(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var name string
	var clientID int64
	if err := m.a.DB.QueryRow(ctx, `select name, client_id from credentials where id = $1`, id).Scan(&name, &clientID); err != nil {
		return notFound(err, "credential")
	}
	action, sql := "archive", `update credentials set archived_at = coalesce(archived_at, now()) where id = $1`
	if r.URL.Query().Get("permanent") == "1" {
		action, sql = "delete", `delete from credentials where id = $1`
	}
	if _, err := m.a.DB.Exec(ctx, sql, id); err != nil {
		return err
	}
	m.a.Audit(r, action, "credential", id, clientID, name)
	httpx.OK(w, map[string]any{"ok": true, "action": action})
	return nil
}

func (m *module) restoreCredential(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	if _, err := m.a.DB.Exec(ctx, `update credentials set archived_at = null where id = $1`, id); err != nil {
		return err
	}
	row, err := m.credentialRow(ctx, id)
	if err != nil {
		return err
	}
	name, _ := row["name"].(string)
	clientID, _ := row["client_id"].(int64)
	m.a.Audit(r, "restore", "credential", id, clientID, name)
	httpx.OK(w, row)
	return nil
}

// ---------------------------------------------------------------- secrets

type openedCredential struct {
	name     string
	clientID int64
	secrets  map[string]string
}

// openCredential decrypts the secrets of an active credential. Archived credentials must be restored first.
func (m *module) openCredential(ctx context.Context, id int64) (*openedCredential, error) {
	c := &openedCredential{secrets: map[string]string{}}
	var archived *time.Time
	sealed := make([][]byte, len(credentialSecrets))
	err := m.a.DB.QueryRow(ctx, `select name, client_id, archived_at, username_enc, password_enc, otp_secret_enc, notes_enc
		from credentials where id = $1`, id).Scan(&c.name, &c.clientID, &archived, &sealed[0], &sealed[1], &sealed[2], &sealed[3])
	if err != nil {
		return nil, notFound(err, "credential")
	}
	if archived != nil {
		return nil, httpx.Conflict("this credential is archived; restore it to view its secrets")
	}
	for i, k := range credentialSecrets {
		if c.secrets[k], err = m.a.Vault.Open(sealed[i]); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (m *module) revealCredential(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	c, err := m.openCredential(r.Context(), id)
	if err != nil {
		return err
	}
	m.a.Audit(r, "view_secret", "credential", id, c.clientID, "Revealed secrets of "+c.name)
	httpx.OK(w, map[string]any{"id": id, "name": c.name, "username": c.secrets["username"], "password": c.secrets["password"],
		"otp_secret": c.secrets["otp_secret"], "notes": c.secrets["notes"]})
	return nil
}

func (m *module) credentialOTP(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	// This is a GET, so the read-only block on writes does not cover it; a one-time code is still a secret.
	if !auth.From(r.Context()).CanWrite() {
		return httpx.Forbidden("your role cannot view secrets")
	}
	c, err := m.openCredential(r.Context(), id)
	if err != nil {
		return err
	}
	if c.secrets["otp_secret"] == "" {
		return httpx.BadRequest("this credential has no one-time password secret")
	}
	now := time.Now()
	code, err := totp.GenerateCode(c.secrets["otp_secret"], now)
	if err != nil {
		return err
	}
	m.a.Audit(r, "view_secret", "credential", id, c.clientID, "Generated a one-time code for "+c.name)
	httpx.OK(w, map[string]any{"code": code, "seconds_remaining": 30 - now.Unix()%30})
	return nil
}
