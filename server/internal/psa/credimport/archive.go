package credimport

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
)

// ---------------------------------------------------------------- ZIP exports

func isZip(b []byte) bool {
	return len(b) >= 4 && b[0] == 'P' && b[1] == 'K' && ((b[2] == 3 && b[3] == 4) || (b[2] == 5 && b[3] == 6))
}

// parseZip reads the ZIP exports: 1Password's 1PUX, Proton Pass, and Dashlane. A ZIP's contents say which it is, so
// a format picked by hand is not needed. Only the files named here are read, in memory; attachments are skipped.
func parseZip(data []byte, format string) (*parsed, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil && !errors.Is(err, zip.ErrInsecurePath) { // names are only compared here, never used as paths
		return nil, errorf("the ZIP file could not be opened; check that it is a complete, unchanged export")
	}
	find := func(match func(name string) bool) *zip.File {
		for _, f := range zr.File {
			if !f.FileInfo().IsDir() && match(strings.ReplaceAll(f.Name, `\`, "/")) {
				return f
			}
		}
		return nil
	}
	base := func(want string) func(string) bool {
		return func(name string) bool { return strings.EqualFold(path.Base(name), want) }
	}
	if f := find(func(n string) bool { return n == "export.data" }); f != nil {
		b, err := readZipFile(f)
		if err != nil {
			return nil, err
		}
		return parse1PUXData(b)
	}
	if find(base("data.pgp")) != nil {
		return nil, errorf("this Proton Pass export is encrypted with a passphrase. Export it again without encryption")
	}
	if f := find(base("data.json")); f != nil {
		b, err := readZipFile(f)
		if err != nil {
			return nil, err
		}
		text, _ := decodeText(b)
		return parseProtonJSON(text)
	}
	creds, notes := find(base("credentials.csv")), find(base("securenotes.csv"))
	if creds != nil || notes != nil {
		return parseDashlaneZip(creds, notes, find)
	}
	if format == "1password_1pux" {
		return nil, errorf("this ZIP file has no export.data, so it is not a 1PUX export")
	}
	return nil, errorf("the ZIP file is not a 1Password (1PUX), Proton Pass, or Dashlane export")
}

func readZipFile(f *zip.File) ([]byte, error) {
	if f.UncompressedSize64 > maxZipEntry {
		return nil, errorf("a file inside the ZIP is larger than %d MiB", maxZipEntry>>20)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, errorf("the ZIP file could not be read; check that it is a complete, unchanged export")
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, maxZipEntry+1)) // the size in the header may be wrong
	if err != nil {
		return nil, errorf("the ZIP file could not be read; check that it is a complete, unchanged export")
	}
	if len(b) > maxZipEntry {
		return nil, errorf("a file inside the ZIP is larger than %d MiB", maxZipEntry>>20)
	}
	return b, nil
}

// parseDashlaneZip reads Dashlane's ZIP of CSV files: logins and secure notes. Payments, IDs, and personal
// information are left out.
func parseDashlaneZip(creds, notes *zip.File, find func(func(string) bool) *zip.File) (*parsed, error) {
	p := &parsed{format: "dashlane_csv"}
	if creds != nil {
		b, err := readZipFile(creds)
		if err != nil {
			return nil, err
		}
		text, _ := decodeText(b)
		t, err := readCSV(text, true)
		if err != nil {
			return nil, err
		}
		sub := readTable(csvSpecByID("dashlane_csv"), t)
		p.items, p.ignored = sub.items, sub.ignored
	}
	if notes != nil {
		b, err := readZipFile(notes)
		if err != nil {
			return nil, err
		}
		text, _ := decodeText(b)
		t, err := readCSV(text, true)
		if err != nil {
			return nil, err
		}
		for _, rec := range t.rows {
			r := &row{t: t, rec: rec, used: map[int]bool{}}
			it := item{kind: KindNote, name: r.get("title"), notes: r.raw("note"), folder: r.get("category")}
			r.rest(&it)
			p.items = append(p.items, it)
		}
	}
	var left []string
	for _, name := range []string{"payments.csv", "ids.csv", "personalInfo.csv"} {
		n := name
		if find(func(f string) bool { return strings.EqualFold(path.Base(f), n) }) != nil {
			left = append(left, name)
		}
	}
	if len(left) > 0 {
		p.warnings = append(p.warnings, fmt.Sprintf("Dashlane's payments, IDs, and personal information (%s) are not imported.", strings.Join(left, ", ")))
	}
	return p, nil
}

// ---------------------------------------------------------------- 1Password 1PUX

type opField struct {
	Title string                     `json:"title"`
	ID    string                     `json:"id"`
	Value map[string]json.RawMessage `json:"value"`
}

type opItem struct {
	State        string `json:"state"`
	CategoryUUID string `json:"categoryUuid"`
	Overview     struct {
		Title string `json:"title"`
		URL   string `json:"url"`
		URLs  []struct {
			URL string `json:"url"`
		} `json:"urls"`
	} `json:"overview"`
	Details struct {
		LoginFields []struct {
			Value       string `json:"value"`
			Name        string `json:"name"`
			FieldType   string `json:"fieldType"`
			Designation string `json:"designation"`
		} `json:"loginFields"`
		NotesPlain string `json:"notesPlain"`
		Password   string `json:"password"`
		Sections   []struct {
			Title  string    `json:"title"`
			Fields []opField `json:"fields"`
		} `json:"sections"`
		DocumentAttributes json.RawMessage `json:"documentAttributes"`
	} `json:"details"`
}

// 1Password categories by UUID.
var opKinds = map[string]string{
	"001": KindLogin, "005": KindLogin, "003": KindNote,
	"002": KindPayment, "101": KindPayment,
	"004": KindIdentity, "103": KindIdentity, "104": KindIdentity, "105": KindIdentity, "106": KindIdentity,
	"107": KindIdentity, "108": KindIdentity, "113": KindIdentity,
}

// parse1PUXData reads export.data, the JSON inside a 1PUX.
func parse1PUXData(b []byte) (*parsed, error) {
	var ex struct {
		Accounts []struct {
			Vaults []struct {
				Attrs struct {
					Name string `json:"name"`
				} `json:"attrs"`
				Items []json.RawMessage `json:"items"`
			} `json:"vaults"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(b, &ex); err != nil {
		return nil, jsonError(err, "1password_1pux")
	}
	p := &parsed{format: "1password_1pux"}
	for _, acct := range ex.Accounts {
		for _, vault := range acct.Vaults {
			for _, raw := range vault.Items {
				var oi opItem
				// Older exports wrap each item: {"item": {...}}.
				var wrapped struct {
					Item *json.RawMessage `json:"item"`
				}
				if json.Unmarshal(raw, &wrapped) == nil && wrapped.Item != nil {
					raw = *wrapped.Item
				}
				if err := json.Unmarshal(raw, &oi); err != nil {
					return nil, jsonError(err, "1password_1pux")
				}
				p.items = append(p.items, read1PUXItem(&oi, vault.Attrs.Name))
			}
		}
	}
	return p, nil
}

func read1PUXItem(oi *opItem, vault string) item {
	it := item{name: oi.Overview.Title, folder: vault, notes: oi.Details.NotesPlain, kind: opKinds[oi.CategoryUUID]}
	if it.kind == "" {
		it.kind = KindOther
	}
	if oi.State == "archived" {
		it.reason = "Archived"
	}
	it.urls = append(it.urls, oi.Overview.URL)
	for _, u := range oi.Overview.URLs {
		it.urls = append(it.urls, u.URL)
	}
	for _, lf := range oi.Details.LoginFields {
		switch {
		case lf.Designation == "username" && it.username == "":
			it.username = lf.Value
		case lf.Designation == "password" && it.password == "":
			it.password = lf.Value
		case lf.FieldType == "T" || lf.FieldType == "E" || lf.FieldType == "P" || lf.FieldType == "N" || lf.FieldType == "U":
			it.add(humanize(lf.Name), lf.Value)
		}
	}
	if it.password == "" {
		it.password = oi.Details.Password
	}
	for _, sec := range oi.Details.Sections {
		for _, f := range sec.Fields {
			read1PUXField(&it, sec.Title, f)
		}
	}
	if len(oi.Details.DocumentAttributes) > 0 && string(oi.Details.DocumentAttributes) != "null" {
		it.warn("The attached file is not imported.")
	}
	return it
}

func read1PUXField(it *item, section string, f opField) {
	name := f.Title
	if name == "" {
		name = humanize(f.ID)
	}
	if section != "" && !strings.EqualFold(section, name) {
		name = section + ": " + name
	}
	id, title := strings.ToLower(f.ID), strings.ToLower(f.Title)
	for k, raw := range f.Value {
		var s string
		switch k {
		case "totp":
			_ = json.Unmarshal(raw, &s)
			if it.otp == "" {
				it.otp = s
				return
			}
		case "date":
			var n int64
			if json.Unmarshal(raw, &n) == nil && n != 0 {
				s = time.Unix(n, 0).UTC().Format("2006-01-02")
			}
		case "monthYear":
			var n int
			if json.Unmarshal(raw, &n) == nil && n > 0 {
				s = fmt.Sprintf("%02d/%d", n%100, n/100)
			}
		case "email":
			if json.Unmarshal(raw, &s) != nil {
				var e struct {
					Address string `json:"email_address"`
				}
				_ = json.Unmarshal(raw, &e)
				s = e.Address
			}
		case "address":
			var parts []field
			flatten(raw, "", &parts)
			var vals []string
			for _, pt := range parts {
				vals = append(vals, pt.value)
			}
			s = strings.Join(vals, ", ")
		case "sshKey":
			var key struct {
				PrivateKey string `json:"privateKey"`
				Metadata   struct {
					PublicKey   string `json:"publicKey"`
					Fingerprint string `json:"fingerprint"`
				} `json:"metadata"`
			}
			_ = json.Unmarshal(raw, &key)
			it.add("Private key", key.PrivateKey)
			it.add("Public key", key.Metadata.PublicKey)
			it.add("Fingerprint", key.Metadata.Fingerprint)
			return
		case "file":
			it.warn("The attached file is not imported.")
			return
		case "reference", "passkey":
			return
		default:
			if json.Unmarshal(raw, &s) != nil {
				var n json.Number
				if json.Unmarshal(raw, &n) == nil {
					s = n.String()
				}
			}
		}
		switch {
		case s == "":
		case it.username == "" && (id == "username" || title == "username" || title == "user name"):
			it.username = s
		case it.password == "" && (id == "password" || id == "credential" || title == "password"):
			it.password = s
		case id == "hostname" || id == "server" || id == "url" || title == "server" || title == "website" || title == "url":
			it.urls = append(it.urls, s)
		default:
			it.add(name, s)
		}
	}
}
