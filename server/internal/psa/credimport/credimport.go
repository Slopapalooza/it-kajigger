// Package credimport reads the export files of password managers and web browsers into one shape for the
// credential import. It only parses, in memory: nothing is written to disk or logged here, and no error or warning
// quotes the file's content, so none of them can carry a secret.
package credimport

import (
	"bytes"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxFileBytes = 20 << 20 // the largest export accepted
	MaxItems     = 5000     // the most entries one import reads

	maxZipEntry = 64 << 20 // the uncompressed size of one file read from a ZIP export
	maxName     = 200
	maxFolder   = 200
	maxURI      = 2048
)

// Kinds of entry.
const (
	KindLogin    = "login"
	KindNote     = "note"
	KindPayment  = "payment"  // payment cards and bank accounts
	KindIdentity = "identity" // identities and personal documents
	KindOther    = "other"    // SSH keys, Wi-Fi, servers, databases, licenses, ...
)

// Entry is one record of an export, mapped onto a credential.
type Entry struct {
	Kind     string
	Name     string
	Username string
	Password string
	URI      string // the first URL; any others are listed in Notes
	Folder   string // the folder, group, vault, or collection path, "/" between levels
	OTP      string // a base32 TOTP secret IT-Kajigger can generate codes from, or ""
	Notes    string // the record's notes, then its other URLs and custom fields
	Fields   int    // custom fields listed in Notes

	// PasswordChanged is when the export says the password was last set, when it says so.
	PasswordChanged *time.Time
	// Suggested is false for records an import should leave out unless asked: payment details, personal
	// information, and records in a trash or archive. Reason says why.
	Suggested bool
	Reason    string
	Warnings  []string
}

// Result is a parsed export.
type Result struct {
	Format   string // a Formats id
	Label    string
	Entries  []Entry
	Ignored  int      // empty records and folder records
	Warnings []string // about the file as a whole
}

// Format is a supported export format.
type Format struct {
	ID, Label string
}

// Formats lists the formats Parse reads, in the order a format picker shows them.
var Formats = []Format{
	{"bitwarden_json", "Bitwarden (JSON)"},
	{"bitwarden_csv", "Bitwarden (CSV)"},
	{"1password_1pux", "1Password (1PUX)"},
	{"1password_csv", "1Password (CSV)"},
	{"lastpass_csv", "LastPass (CSV)"},
	{"keepass_xml", "KeePass or KeePassXC (XML)"},
	{"keepassxc_csv", "KeePassXC (CSV)"},
	{"keepass_csv", "KeePass (CSV)"},
	{"dashlane_csv", "Dashlane (CSV or ZIP)"},
	{"keeper_csv", "Keeper (CSV)"},
	{"keeper_json", "Keeper (JSON)"},
	{"nordpass_csv", "NordPass (CSV)"},
	{"protonpass_json", "Proton Pass (JSON or ZIP)"},
	{"protonpass_csv", "Proton Pass (CSV)"},
	{"roboform_csv", "RoboForm (CSV)"},
	{"zohovault_csv", "Zoho Vault (CSV)"},
	{"enpass_json", "Enpass (JSON)"},
	{"chrome_csv", "Chrome, Edge, or another Chromium browser (CSV)"},
	{"firefox_csv", "Firefox (CSV)"},
	{"safari_csv", "Safari or Apple Passwords (CSV)"},
	{"generic_csv", "Other CSV (columns matched by name)"},
}

func label(id string) string {
	for _, f := range Formats {
		if f.ID == id {
			return f.Label
		}
	}
	return id
}

// Error is a problem with the file. Its message is safe to show: it never quotes the file's content.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func errorf(format string, args ...any) error { return &Error{fmt.Sprintf(format, args...)} }

// item is a record as a parser reads it, before normalize.
type item struct {
	kind     string
	name     string
	username string
	password string
	urls     []string
	notes    string
	folder   string
	otp      string
	fields   []field
	changed  *time.Time
	reason   string // why the record is not suggested (in the trash, archived)
	warnings []string
}

type field struct{ name, value string }

// add keeps a custom field with a value.
func (it *item) add(name, value string) {
	if strings.TrimSpace(value) == "" {
		return
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Field"
	}
	it.fields = append(it.fields, field{name, strings.TrimSpace(value)})
}

func (it *item) warn(msg string) {
	for _, w := range it.warnings {
		if w == msg {
			return
		}
	}
	it.warnings = append(it.warnings, msg)
}

// parsed is what one format's parser returns.
type parsed struct {
	format   string
	items    []item
	ignored  int
	warnings []string
}

// Parse reads an export. format is a Formats id, or "" (or "auto") to detect it from the content. filename is only a
// hint. Errors that are *Error describe the file and are safe to show.
func Parse(data []byte, filename, format string) (*Result, error) {
	if format == "auto" {
		format = ""
	}
	if format != "" && label(format) == format {
		return nil, errorf("unknown format; choose one from the list")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errorf("the file is empty")
	}
	if len(data) > MaxFileBytes {
		return nil, errorf("the file is larger than %d MiB", MaxFileBytes>>20)
	}
	p, err := parseAny(data, filename, format)
	if err != nil {
		return nil, err
	}
	res := &Result{Format: p.format, Label: label(p.format), Ignored: p.ignored, Warnings: p.warnings}
	for i := range p.items {
		e, ok := normalize(&p.items[i])
		if !ok {
			res.Ignored++
			continue
		}
		if len(res.Entries) == MaxItems {
			return nil, errorf("the file has more than %d records; split the export and import it in parts", MaxItems)
		}
		res.Entries = append(res.Entries, e)
	}
	if len(res.Entries) == 0 {
		return nil, errorf("the file was read as %s, but it has no records to import", res.Label)
	}
	return res, nil
}

func parseAny(data []byte, filename, format string) (*parsed, error) {
	if isZip(data) {
		return parseZip(data, format)
	}
	if isKDBX(data) {
		return nil, errorf("this is a KeePass database (.kdbx), which is encrypted; export it from KeePass or KeePassXC as XML or CSV and import that")
	}
	text, warnings := decodeText(data)
	var p *parsed
	var err error
	switch format {
	case "":
		p, err = detectText(text, filename)
	case "bitwarden_json":
		p, err = parseBitwardenJSON(text)
	case "keeper_json":
		p, err = parseKeeperJSON(text)
	case "protonpass_json":
		p, err = parseProtonJSON(text)
	case "enpass_json":
		p, err = parseEnpassJSON(text)
	case "1password_1pux":
		if strings.HasPrefix(strings.TrimSpace(text), "{") {
			p, err = parse1PUXData([]byte(text)) // export.data taken out of the 1PUX
		} else {
			err = errorf("a 1PUX export is a ZIP file; this file is not one")
		}
	case "keepass_xml":
		p, err = parseKeePassXML(text)
	case "keeper_csv":
		p, err = parseKeeperCSV(text)
	default:
		spec := csvSpecByID(format)
		if spec == nil {
			return nil, errorf("unknown format; choose one from the list")
		}
		p, err = parseCSVWith(spec, text)
	}
	if err != nil {
		return nil, err
	}
	p.warnings = append(warnings, p.warnings...)
	return p, nil
}

// detectText picks the parser for a text export from its first character and its structure.
func detectText(text, filename string) (*parsed, error) {
	t := strings.TrimLeft(text, " \t\r\n")
	switch {
	case strings.HasPrefix(t, "{") || strings.HasPrefix(t, "["):
		return detectJSON(t)
	case strings.HasPrefix(t, "<"):
		return detectXML(t)
	}
	return detectCSV(text, filename)
}

// ---------------------------------------------------------------- text

// decodeText turns the file into UTF-8: a byte order mark says UTF-8 or UTF-16, and a file that is not valid UTF-8
// is read as Windows-1252, the code page older Windows exports use.
func decodeText(b []byte) (string, []string) {
	switch {
	case bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}):
		return string(b[3:]), nil
	case bytes.HasPrefix(b, []byte{0xFF, 0xFE}):
		return decodeUTF16(b[2:], false), nil
	case bytes.HasPrefix(b, []byte{0xFE, 0xFF}):
		return decodeUTF16(b[2:], true), nil
	}
	if utf8.Valid(b) {
		return string(b), nil
	}
	return decode1252(b), []string{"The file is not UTF-8 text, so it was read as Windows-1252. Check accented letters in the preview."}
}

func decodeUTF16(b []byte, bigEndian bool) string {
	units := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if bigEndian {
			units = append(units, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			units = append(units, uint16(b[i+1])<<8|uint16(b[i]))
		}
	}
	var sb strings.Builder
	sb.Grow(len(units))
	for i := 0; i < len(units); i++ {
		u := rune(units[i])
		if u >= 0xD800 && u < 0xDC00 && i+1 < len(units) && units[i+1] >= 0xDC00 && units[i+1] < 0xE000 {
			sb.WriteRune((u-0xD800)<<10 + (rune(units[i+1]) - 0xDC00) + 0x10000)
			i++
			continue
		}
		if u >= 0xD800 && u < 0xE000 {
			sb.WriteRune(utf8.RuneError)
			continue
		}
		sb.WriteRune(u)
	}
	return sb.String()
}

// The Windows-1252 characters in 0x80-0x9F; the rest of the code page matches Latin-1. 0 marks an unused byte.
var cp1252 = [32]rune{
	0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0, 0x017D, 0,
	0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
}

func decode1252(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) + len(b)/8)
	for _, c := range b {
		switch {
		case c < 0x80:
			sb.WriteByte(c)
		case c < 0xA0 && cp1252[c-0x80] != 0:
			sb.WriteRune(cp1252[c-0x80])
		default:
			sb.WriteRune(rune(c))
		}
	}
	return sb.String()
}

func isKDBX(b []byte) bool {
	return len(b) >= 4 && b[0] == 0x03 && b[1] == 0xD9 && b[2] == 0xA2 && b[3] == 0x9A
}

// ---------------------------------------------------------------- normalize

// normalize maps a parsed record onto a credential. false: the record has nothing to import.
func normalize(it *item) (Entry, bool) {
	e := Entry{Kind: it.kind, PasswordChanged: it.changed}
	if e.Kind == "" {
		e.Kind = KindLogin
	}
	name := oneLine(it.name)
	e.Username = oneLine(it.username)
	e.Password = strings.TrimRight(it.password, "\r\n")

	// URLs: the first is the credential's URI, the rest go to the notes.
	var urls []string
	seen := map[string]bool{}
	for _, u := range it.urls {
		u = oneLine(u)
		switch strings.ToLower(u) {
		case "", "http://", "https://", "http://sn":
			continue
		}
		if !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	if len(urls) > 0 {
		e.URI = truncate(urls[0], maxURI)
		urls = urls[1:]
	}

	fields := it.fields
	if raw := strings.TrimSpace(it.otp); raw != "" {
		secret, problem := usableOTP(raw)
		if problem == "" {
			e.OTP = secret
		} else {
			fields = append(fields, field{"One-time code", raw})
			it.warn(problem)
		}
	}

	notes := strings.TrimRight(strings.ReplaceAll(it.notes, "\r\n", "\n"), " \t\r\n")
	var sb strings.Builder
	sb.WriteString(notes)
	section := func(title string) {
		if sb.Len() > 0 {
			sb.WriteString("\n\n")
		}
		sb.WriteString(title)
		sb.WriteString(":")
	}
	if len(urls) > 0 {
		section("Other URLs")
		for _, u := range urls {
			sb.WriteString("\n" + u)
		}
	}
	if len(fields) > 0 {
		section("Fields")
		for _, f := range fields {
			sb.WriteString("\n" + f.name + ": " + strings.ReplaceAll(strings.ReplaceAll(f.value, "\r\n", "\n"), "\n", "\n  "))
		}
	}
	e.Notes = sb.String()
	e.Fields = len(fields)
	e.Folder = truncate(cleanFolder(it.folder), maxFolder)

	if name == "" && e.Username == "" && e.Password == "" && e.URI == "" && e.Notes == "" && e.OTP == "" {
		return e, false
	}
	if e.Kind == KindLogin && e.Username == "" && e.Password == "" && e.URI == "" && e.OTP == "" {
		e.Kind = KindNote
	}
	if name == "" {
		name = hostOf(e.URI)
	}
	if name == "" {
		name = e.Username
	}
	if name == "" {
		name = "Untitled"
	}
	if utf8.RuneCountInString(name) > maxName {
		it.warn(fmt.Sprintf("The name was shortened to %d characters.", maxName))
		name = truncate(name, maxName)
	}
	e.Name = name

	switch {
	case it.reason != "":
		e.Reason = it.reason
	case e.Kind == KindPayment:
		e.Reason = "Payment details"
	case e.Kind == KindIdentity:
		e.Reason = "Personal information"
	}
	e.Suggested = e.Reason == ""
	e.Warnings = it.warnings
	return e, true
}

// oneLine trims a single-line value and joins any line breaks in it with spaces. NUL characters, which a text column
// cannot hold, are dropped.
func oneLine(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("\r", " ", "\n", " ", "\x00", "").Replace(s)), " ")
}

// cleanFolder trims a folder path and writes its levels with "/" between them.
func cleanFolder(s string) string {
	s = strings.ReplaceAll(oneLine(s), `\`, "/")
	var parts []string
	for _, p := range strings.Split(s, "/") {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, p)
		}
	}
	return strings.Join(parts, "/")
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:n]))
}

// hostOf returns the host name of a URL or of a bare host ("portal.example.com/login"), without "www.".
func hostOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		u, err = url.Parse("http://" + raw)
		if err != nil {
			return ""
		}
	}
	return strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
}

// HostOf is hostOf for the duplicate check: the host of a credential's URI.
func HostOf(raw string) string { return hostOf(raw) }
