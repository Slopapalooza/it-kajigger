package credimport

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------- reading

type table struct {
	cols map[string]int // lower-case, trimmed header name -> index (the first column of that name)
	head []string       // the header as written
	rows [][]string
}

// readCSV reads CSV text. The delimiter (comma, semicolon, or tab) is taken from the first line, and an Excel
// "sep=" line is honored. With header, the first record names the columns.
func readCSV(text string, header bool) (*table, error) {
	text = strings.TrimLeft(text, "\r\n")
	delim := ','
	if first, rest, ok := strings.Cut(text, "\n"); ok && strings.HasPrefix(strings.ToLower(first), "sep=") && len(strings.TrimSpace(first)) == 5 {
		delim = rune(strings.TrimSpace(first)[4])
		text = rest
	} else {
		delim = guessDelimiter(first)
	}
	r := csv.NewReader(strings.NewReader(text))
	r.Comma = delim
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	t := &table{cols: map[string]int{}}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				return nil, errorf("the CSV could not be read near line %d; check that the file is a complete, unchanged export", pe.StartLine)
			}
			return nil, errorf("the CSV could not be read")
		}
		if blank(rec) {
			continue
		}
		if header && t.head == nil {
			t.head = rec
			for i, h := range rec {
				k := strings.ToLower(strings.TrimSpace(h))
				if _, dup := t.cols[k]; !dup && k != "" {
					t.cols[k] = i
				}
			}
			continue
		}
		t.rows = append(t.rows, rec)
		if len(t.rows) > MaxItems*2 {
			return nil, errorf("the file has more than %d records; split the export and import it in parts", MaxItems)
		}
	}
	return t, nil
}

// guessDelimiter counts the candidate delimiters outside quotes in the header line.
func guessDelimiter(line string) rune {
	counts := map[rune]int{}
	quoted := false
	for _, c := range line {
		switch {
		case c == '"':
			quoted = !quoted
		case !quoted && (c == ',' || c == ';' || c == '\t'):
			counts[c]++
		}
	}
	best, n := ',', counts[',']
	for _, c := range []rune{';', '\t'} {
		if counts[c] > n {
			best, n = c, counts[c]
		}
	}
	return best
}

func blank(rec []string) bool {
	for _, v := range rec {
		if strings.TrimSpace(v) != "" {
			return false
		}
	}
	return true
}

func (t *table) has(names ...string) bool {
	for _, n := range names {
		if _, ok := t.cols[n]; !ok {
			return false
		}
	}
	return true
}

func (t *table) hasAny(names ...string) bool {
	for _, n := range names {
		if _, ok := t.cols[n]; ok {
			return true
		}
	}
	return false
}

// row reads one record by column name and remembers which columns were read, so the rest can become fields.
type row struct {
	t    *table
	rec  []string
	used map[int]bool
}

// raw returns the value of the first of the named columns that the file has, as written.
func (r *row) raw(names ...string) string {
	for _, n := range names {
		i, ok := r.t.cols[n]
		if !ok {
			continue
		}
		r.used[i] = true
		if i < len(r.rec) {
			return r.rec[i]
		}
		return ""
	}
	return ""
}

// get is raw, trimmed.
func (r *row) get(names ...string) string { return strings.TrimSpace(r.raw(names...)) }

// skip marks columns that never become fields (timestamps, flags, ids).
func (r *row) skip(names ...string) {
	for _, n := range names {
		if i, ok := r.t.cols[n]; ok {
			r.used[i] = true
		}
	}
}

// rest adds every column not read yet that has a value as a field, under its header.
func (r *row) rest(it *item) {
	for i, v := range r.rec {
		if r.used[i] || strings.TrimSpace(v) == "" {
			continue
		}
		name := "Column " + strconv.Itoa(i+1)
		if i < len(r.t.head) && strings.TrimSpace(r.t.head[i]) != "" {
			name = strings.TrimSpace(r.t.head[i])
		}
		it.add(name, v)
	}
}

// ---------------------------------------------------------------- formats

// csvSpec is a CSV export format: how to recognize its header and how to read a record.
type csvSpec struct {
	id    string
	match func(t *table) bool
	// read fills the item from a record; false drops the record (a folder record, for example).
	read func(r *row, it *item) bool
	// extras turns unread columns with a value into custom fields.
	extras bool
}

// The order is the detection order: specific headers before the ones they contain.
var csvSpecs = []*csvSpec{
	{id: "bitwarden_csv", match: func(t *table) bool {
		return t.has("type", "name", "login_uri", "login_username", "login_password")
	}, read: readBitwardenCSV},
	{id: "lastpass_csv", match: func(t *table) bool {
		return t.has("url", "username", "password", "extra", "name", "grouping")
	}, read: readLastPassCSV},
	{id: "1password_csv", match: func(t *table) bool {
		return t.has("title", "username", "password", "otpauth") && t.hasAny("archived", "favorite", "tags")
	}, read: read1PasswordCSV, extras: true},
	{id: "safari_csv", match: func(t *table) bool {
		return t.has("title", "url", "username", "password", "otpauth")
	}, read: readSafariCSV, extras: true},
	{id: "protonpass_csv", match: func(t *table) bool {
		return t.has("type", "name", "url", "email", "username", "password", "note", "totp", "vault")
	}, read: readProtonCSV},
	{id: "nordpass_csv", match: func(t *table) bool {
		return t.has("name", "url", "username", "password", "note") && (t.has("cardholdername") || t.has("additional_urls"))
	}, read: readNordPassCSV, extras: true},
	{id: "dashlane_csv", match: func(t *table) bool {
		return t.has("username", "title", "password", "url") && t.hasAny("username2", "otpsecret", "otpurl")
	}, read: readDashlaneCSV, extras: true},
	{id: "keepassxc_csv", match: func(t *table) bool {
		return t.has("group", "title", "username", "password", "url", "notes")
	}, read: readKeePassXCCSV, extras: true},
	{id: "keepass_csv", match: func(t *table) bool {
		return t.has("account", "login name", "password", "web site")
	}, read: readKeePassCSV, extras: true},
	{id: "roboform_csv", match: func(t *table) bool {
		return t.has("name", "url", "login", "pwd") && t.hasAny("folder", "matchurl", "rffieldsv2")
	}, read: readRoboFormCSV},
	{id: "zohovault_csv", match: func(t *table) bool {
		return t.has("secretdata") && t.hasAny("password name", "secret name")
	}, read: readZohoCSV},
	{id: "firefox_csv", match: func(t *table) bool {
		return t.has("url", "username", "password", "httprealm", "formactionorigin")
	}, read: readFirefoxCSV},
	{id: "chrome_csv", match: func(t *table) bool {
		if !t.has("name", "url", "username", "password") {
			return false
		}
		for c := range t.cols {
			switch c {
			case "name", "url", "username", "password", "note", "notes":
			default:
				return false
			}
		}
		return true
	}, read: readChromeCSV},
	{id: "generic_csv", match: func(t *table) bool {
		return t.hasAny(passwordCols...) || (t.hasAny(nameCols...) && t.hasAny(notesCols...))
	}, read: readGenericCSV, extras: true},
}

func csvSpecByID(id string) *csvSpec {
	for _, s := range csvSpecs {
		if s.id == id {
			return s
		}
	}
	return nil
}

func detectCSV(text, filename string) (*parsed, error) {
	t, err := readCSV(text, true)
	if err != nil {
		return nil, err
	}
	if keeperHeader(t.head) {
		return parseKeeperCSV(text)
	}
	for _, s := range csvSpecs {
		if s.match(t) {
			return readTable(s, t), nil
		}
	}
	hint := ""
	if strings.EqualFold(path.Ext(filename), ".csv") || len(t.head) >= 7 {
		hint = " A Keeper CSV export has no header row: choose Keeper (CSV)."
	}
	return nil, errorf("the file's format was not recognized. Choose the password manager it came from.%s", hint)
}

func parseCSVWith(s *csvSpec, text string) (*parsed, error) {
	t, err := readCSV(text, true)
	if err != nil {
		return nil, err
	}
	if !s.match(t) {
		return nil, errorf("the file does not have the columns of a %s export", label(s.id))
	}
	return readTable(s, t), nil
}

func readTable(s *csvSpec, t *table) *parsed {
	p := &parsed{format: s.id}
	for _, rec := range t.rows {
		r := &row{t: t, rec: rec, used: map[int]bool{}}
		it := item{}
		if !s.read(r, &it) {
			p.ignored++
			continue
		}
		if s.extras {
			r.rest(&it)
		}
		p.items = append(p.items, it)
	}
	return p
}

// splitList splits a comma-separated list (Bitwarden's URIs and collections, Proton Pass's URLs).
func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// fieldLines reads "name: value" lines (Bitwarden's fields column, Zoho Vault's secret data).
func fieldLines(s string) []field {
	var out []field
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			name, value = "Field", line
		}
		out = append(out, field{strings.TrimSpace(name), strings.TrimSpace(value)})
	}
	return out
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "y":
		return true
	}
	return false
}

// ---------------------------------------------------------------- readers

func readBitwardenCSV(r *row, it *item) bool {
	switch strings.ToLower(r.get("type")) {
	case "note", "securenote":
		it.kind = KindNote
	case "card":
		it.kind = KindPayment
	case "identity":
		it.kind = KindIdentity
	case "login", "":
		it.kind = KindLogin
	default:
		it.kind = KindOther
	}
	it.name = r.get("name")
	it.notes = r.raw("notes")
	it.folder = r.get("folder")
	if cols := splitList(r.get("collections")); it.folder == "" && len(cols) > 0 {
		it.folder = cols[0]
	}
	it.urls = splitList(r.get("login_uri"))
	it.username = r.get("login_username")
	it.password = r.raw("login_password")
	it.otp = r.get("login_totp")
	it.fields = append(it.fields, fieldLines(r.raw("fields"))...)
	return true
}

func readLastPassCSV(r *row, it *item) bool {
	it.name = r.get("name")
	if g := r.get("grouping"); !strings.EqualFold(g, "(none)") {
		it.folder = g
	}
	it.username = r.get("username")
	it.password = r.raw("password")
	it.otp = r.get("totp")
	extra := r.raw("extra")
	if u := r.get("url"); strings.EqualFold(u, "http://sn") {
		it.kind = KindNote
		readLastPassNote(it, extra)
	} else {
		it.kind = KindLogin
		it.urls = []string{u}
		it.notes = extra
	}
	return true
}

// readLastPassNote reads a secure note. Notes of a type ("NoteType:Server") are "Key:Value" lines, with the free
// notes last under "Notes:".
func readLastPassNote(it *item, extra string) {
	extra = strings.ReplaceAll(extra, "\r\n", "\n")
	if !strings.HasPrefix(extra, "NoteType:") {
		it.notes = extra
		return
	}
	lines := strings.Split(extra, "\n")
	noteType := ""
lines:
	for i, line := range lines {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			if n := len(it.fields); n > 0 {
				it.fields[n-1].value += "\n" + line
			}
			continue
		}
		switch key {
		case "NoteType":
			noteType = value
		case "Language":
		case "Notes":
			it.notes = strings.Join(append([]string{value}, lines[i+1:]...), "\n")
			break lines
		case "Username", "User Name":
			if it.username == "" {
				it.username = value
			} else {
				it.add(key, value)
			}
		case "Password":
			if it.password == "" {
				it.password = value
			} else {
				it.add(key, value)
			}
		case "Hostname", "Server", "URL", "Website":
			it.urls = append(it.urls, value)
		default:
			it.add(key, value)
		}
	}
	switch noteType {
	case "Credit Card", "Bank Account":
		it.kind = KindPayment
	case "Address", "Passport", "Driver's License", "Social Security", "Health Insurance", "Insurance", "Membership":
		it.kind = KindIdentity
	case "Server", "Database", "SSH Key", "Wi-Fi Password", "Email Account", "Instant Messenger", "Software License":
		it.kind = KindOther
	}
}

func read1PasswordCSV(r *row, it *item) bool {
	it.name = r.get("title")
	it.urls = []string{r.get("url", "website")}
	it.username = r.get("username")
	it.password = r.raw("password")
	it.otp = r.get("otpauth")
	it.notes = r.raw("notes", "notesplain")
	it.folder = r.get("tags", "vault")
	if truthy(r.get("archived")) {
		it.reason = "Archived"
	}
	switch strings.ToLower(r.get("type")) {
	case "secure note":
		it.kind = KindNote
	case "credit card", "bank account":
		it.kind = KindPayment
	case "identity", "passport", "driver license", "social security number":
		it.kind = KindIdentity
	}
	r.skip("favorite")
	return true
}

func readSafariCSV(r *row, it *item) bool {
	it.name = r.get("title")
	it.urls = []string{r.get("url")}
	it.username = r.get("username")
	it.password = r.raw("password")
	it.notes = r.raw("notes")
	it.otp = r.get("otpauth")
	return true
}

func readProtonCSV(r *row, it *item) bool {
	switch r.get("type") {
	case "login", "":
		it.kind = KindLogin
	case "note":
		it.kind = KindNote
	case "creditCard":
		it.kind = KindPayment
	case "identity":
		it.kind = KindIdentity
	case "alias":
		it.kind, it.reason = KindOther, "Email alias"
	default:
		it.kind = KindOther
	}
	it.name = r.get("name")
	it.urls = splitList(r.get("url"))
	email, user := r.get("email"), r.get("username")
	it.username = user
	if user == "" {
		it.username = email
	} else if email != "" && !strings.EqualFold(email, user) {
		it.add("Email", email)
	}
	it.password = r.raw("password")
	it.notes = r.raw("note")
	it.otp = r.get("totp")
	it.folder = r.get("vault")
	return true
}

func readNordPassCSV(r *row, it *item) bool {
	switch strings.ToLower(r.get("type")) {
	case "folder":
		return false
	case "note":
		it.kind = KindNote
	case "credit_card":
		it.kind = KindPayment
	case "identity":
		it.kind = KindIdentity
	case "password", "":
		it.kind = KindLogin
	default:
		it.kind = KindOther
	}
	it.name = r.get("name")
	it.urls = append([]string{r.get("url")}, jsonOrList(r.get("additional_urls"))...)
	it.username = r.get("username")
	it.password = r.raw("password")
	it.notes = r.raw("note")
	it.folder = r.get("folder")
	if cf := r.get("custom_fields"); cf != "" {
		var list []struct {
			Label string `json:"label"`
			Value string `json:"value"`
		}
		if json.Unmarshal([]byte(cf), &list) == nil {
			for _, f := range list {
				it.add(f.Label, f.Value)
			}
		} else {
			it.add("Custom fields", cf)
		}
	}
	return true
}

// jsonOrList reads a JSON array of strings, or failing that a comma-separated list.
func jsonOrList(s string) []string {
	var list []string
	if json.Unmarshal([]byte(s), &list) == nil {
		return list
	}
	return splitList(s)
}

func readDashlaneCSV(r *row, it *item) bool {
	it.name = r.get("title")
	it.urls = []string{r.get("url")}
	it.username = r.get("username")
	for _, alt := range []string{r.get("username2"), r.get("username3")} {
		if it.username == "" {
			it.username = alt
		} else {
			it.add("Other username", alt)
		}
	}
	it.password = r.raw("password")
	it.notes = r.raw("note")
	it.folder = r.get("category")
	it.otp = r.get("otpurl", "otpsecret")
	r.skip("otpsecret", "otpurl")
	return true
}

func readKeePassXCCSV(r *row, it *item) bool {
	group := strings.Split(strings.ReplaceAll(r.get("group"), `\`, "/"), "/")
	if len(group) > 1 {
		group = group[1:] // the first level is the database's root group
		if strings.EqualFold(strings.TrimSpace(group[0]), "Recycle Bin") {
			it.reason = "In the recycle bin"
		}
		it.folder = strings.Join(group, "/")
	}
	it.name = r.get("title")
	it.username = r.get("username")
	it.password = r.raw("password")
	it.urls = []string{r.get("url")}
	it.notes = r.raw("notes")
	it.otp = r.get("totp")
	r.skip("icon", "last modified", "created")
	return true
}

func readKeePassCSV(r *row, it *item) bool {
	it.name = r.get("account")
	it.username = r.get("login name")
	it.password = r.raw("password")
	it.urls = []string{r.get("web site")}
	it.notes = r.raw("comments")
	it.folder = r.get("group")
	return true
}

func readRoboFormCSV(r *row, it *item) bool {
	it.name = r.get("name")
	it.urls = []string{r.get("url")}
	if it.urls[0] == "" {
		it.urls[0] = r.get("matchurl")
	}
	it.username = r.get("login")
	it.password = r.raw("pwd")
	it.notes = r.raw("note")
	it.folder = r.get("folder")
	return true
}

func readZohoCSV(r *row, it *item) bool {
	it.name = r.get("password name", "secret name")
	it.urls = []string{r.get("password url", "secret url")}
	it.notes = r.raw("notes")
	it.folder = r.get("chambername", "folder name")
	it.otp = r.get("login_totp", "totp")
	for _, col := range []string{"secretdata", "customdata"} {
		for _, f := range fieldLines(r.raw(col)) {
			switch strings.ToLower(f.name) {
			case "secrettype":
			case "username", "user name", "login", "login name", "email":
				if it.username == "" {
					it.username = f.value
				} else {
					it.add(f.name, f.value)
				}
			case "password":
				if it.password == "" {
					it.password = f.value
				} else {
					it.add(f.name, f.value)
				}
			default:
				it.add(f.name, f.value)
			}
		}
	}
	return true
}

func readFirefoxCSV(r *row, it *item) bool {
	it.urls = []string{r.get("url")}
	it.username = r.get("username")
	it.password = r.raw("password")
	if ms, err := strconv.ParseInt(r.get("timepasswordchanged"), 10, 64); err == nil && ms > 0 {
		it.changed = pastTime(time.UnixMilli(ms))
	}
	return true
}

func readChromeCSV(r *row, it *item) bool {
	it.name = r.get("name")
	it.urls = []string{r.get("url")}
	it.username = r.get("username")
	it.password = r.raw("password")
	it.notes = r.raw("note", "notes")
	return true
}

// Column names the generic reader recognizes, in order of preference.
var (
	nameCols     = []string{"title", "name", "account", "item name", "entry", "service", "site", "label"}
	usernameCols = []string{"username", "user name", "login", "login name", "user", "userid", "user id", "login_username", "email", "e-mail", "email address"}
	passwordCols = []string{"password", "pass", "pwd", "login_password"}
	urlCols      = []string{"url", "uri", "website", "web site", "website address", "web address", "login url", "login_uri", "address", "link", "hostname", "host"}
	notesCols    = []string{"notes", "note", "comments", "comment", "extra", "remarks"}
	folderCols   = []string{"folder", "group", "grouping", "folder name", "category", "collection", "collections", "vault", "path"}
	otpCols      = []string{"totp", "otp", "otpauth", "login_totp", "totp secret", "otp secret", "otpsecret", "otpurl", "one-time password", "2fa", "mfa"}
)

func readGenericCSV(r *row, it *item) bool {
	it.name = r.get(nameCols...)
	it.username = r.get(usernameCols...)
	it.password = r.raw(passwordCols...)
	it.urls = []string{r.get(urlCols...)}
	it.notes = r.raw(notesCols...)
	it.folder = r.get(folderCols...)
	it.otp = r.get(otpCols...)
	r.skip("favorite", "fav", "created", "modified", "last modified", "id", "uuid", "guid")
	return true
}

// ---------------------------------------------------------------- Keeper (no header row)

var keeperHead = []string{"folder", "title", "login", "password", "website address", "notes", "shared folder"}

// keeperHeader reports the header row of Keeper's import template, which some exports start with.
func keeperHeader(head []string) bool {
	if len(head) < len(keeperHead) {
		return false
	}
	for i, h := range keeperHead {
		if strings.ToLower(strings.TrimSpace(head[i])) != h {
			return false
		}
	}
	return true
}

// parseKeeperCSV reads Keeper's CSV export: folder, title, login, password, website address, notes, shared folder,
// then custom fields as name and value pairs. It has no header row.
func parseKeeperCSV(text string) (*parsed, error) {
	t, err := readCSV(text, false)
	if err != nil {
		return nil, err
	}
	p := &parsed{format: "keeper_csv"}
	for i, rec := range t.rows {
		if i == 0 && keeperHeader(rec) {
			continue
		}
		if len(rec) < 5 {
			return nil, errorf("the file does not have the columns of a Keeper (CSV) export")
		}
		col := func(n int) string {
			if n < len(rec) {
				return rec[n]
			}
			return ""
		}
		it := item{kind: KindLogin, name: strings.TrimSpace(col(1)), username: strings.TrimSpace(col(2)), password: col(3),
			urls: []string{col(4)}, notes: col(5)}
		folder, shared := strings.TrimSpace(col(0)), strings.TrimSpace(col(6))
		switch {
		case shared != "" && folder != "":
			it.folder = shared + "/" + folder
		case shared != "":
			it.folder = shared
		default:
			it.folder = folder
		}
		for c := 7; c+1 < len(rec); c += 2 {
			name, value := strings.TrimSpace(rec[c]), rec[c+1]
			if (name == "TFC:Keeper" || name == "$oneTimeCode") && it.otp == "" {
				it.otp = strings.TrimSpace(value)
				continue
			}
			it.add(strings.TrimPrefix(name, "$"), value)
		}
		p.items = append(p.items, it)
	}
	return p, nil
}

// pastTime keeps a time that is not in the future.
func pastTime(t time.Time) *time.Time {
	if t.IsZero() || t.After(time.Now()) || t.Year() < 1995 {
		return nil
	}
	return &t
}
