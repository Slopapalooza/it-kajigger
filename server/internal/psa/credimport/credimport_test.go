package credimport

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// The sample exports in testdata are made up: no real accounts or secrets.

const otpSecret = "JBSWY3DPEHPK3PXP"

func sample(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, b := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func parse(t *testing.T, data []byte, name, format, wantFormat string, wantEntries int) *Result {
	t.Helper()
	res, err := Parse(data, name, format)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if res.Format != wantFormat {
		t.Fatalf("%s: format = %s, want %s", name, res.Format, wantFormat)
	}
	if len(res.Entries) != wantEntries {
		for _, e := range res.Entries {
			t.Logf("entry %q (%s)", e.Name, e.Kind)
		}
		t.Fatalf("%s: %d entries, want %d", name, len(res.Entries), wantEntries)
	}
	if res.Label == "" || res.Label == res.Format {
		t.Errorf("%s: no label for %s", name, res.Format)
	}
	return res
}

// want checks the fields of an entry that a test names; "" in want means the entry's value must be empty too.
type want struct {
	kind, name, username, password, uri, folder, otp string
	notes                                            []string // substrings
	notNotes                                         []string // must not be in the notes
	suggested                                        bool
	reason                                           string
	warnings                                         int
}

func check(t *testing.T, e Entry, w want) {
	t.Helper()
	got := map[string][2]string{
		"kind": {e.Kind, w.kind}, "name": {e.Name, w.name}, "username": {e.Username, w.username}, "password": {e.Password, w.password},
		"uri": {e.URI, w.uri}, "folder": {e.Folder, w.folder}, "otp": {e.OTP, w.otp}, "reason": {e.Reason, w.reason},
	}
	for k, v := range got {
		if v[0] != v[1] {
			t.Errorf("%s: %s = %q, want %q", w.name, k, v[0], v[1])
		}
	}
	for _, s := range w.notes {
		if !strings.Contains(e.Notes, s) {
			t.Errorf("%s: notes lack %q:\n%s", w.name, s, e.Notes)
		}
	}
	for _, s := range w.notNotes {
		if strings.Contains(e.Notes, s) {
			t.Errorf("%s: notes have %q:\n%s", w.name, s, e.Notes)
		}
	}
	if e.Suggested != w.suggested {
		t.Errorf("%s: suggested = %v, want %v", w.name, e.Suggested, w.suggested)
	}
	if len(e.Warnings) != w.warnings {
		t.Errorf("%s: warnings = %q, want %d", w.name, e.Warnings, w.warnings)
	}
}

func TestBitwardenJSON(t *testing.T) {
	res := parse(t, sample(t, "bitwarden.json"), "bitwarden_export.json", "", "bitwarden_json", 4)
	if res.Ignored != 1 {
		t.Errorf("ignored = %d, want 1 (the empty login)", res.Ignored)
	}
	check(t, res.Entries[0], want{kind: KindLogin, name: "Edge firewall", username: "admin", password: "not-a-real-pass-1",
		uri: "https://fw.example.test", folder: "Network/Firewalls", otp: otpSecret,
		notes: []string{"Admin portal", "Other URLs:\nhttps://10.0.0.1:8443", "Serial: FW-0001"}, notNotes: []string{"Linked"},
		suggested: true, warnings: 1})
	if c := res.Entries[0].PasswordChanged; c == nil || c.Format("2006-01-02") != "2025-06-01" {
		t.Errorf("password changed = %v, want 2025-06-01", c)
	}
	check(t, res.Entries[1], want{kind: KindNote, name: "Wi-Fi notes", notes: []string{"Guest network rotates monthly"}, suggested: true})
	check(t, res.Entries[2], want{kind: KindPayment, name: "Company card", notes: []string{"Cardholder name: Pat Example", "Number: 4111111111111111", "Security code: 123"},
		reason: "Payment details"})
	check(t, res.Entries[3], want{kind: KindOther, name: "Deploy key", notes: []string{"Private key: -----BEGIN KEY-----\n  AAAA", "Public key: ssh-ed25519 AAAA"}, suggested: true})
}

func TestBitwardenEncryptedIsRefused(t *testing.T) {
	for _, body := range []string{`{"encrypted": true, "items": []}`, `{"encrypted": true, "passwordProtected": true, "data": "x"}`} {
		_, err := Parse([]byte(body), "x.json", "")
		if err == nil || !strings.Contains(err.Error(), "encrypted") {
			t.Errorf("%s: err = %v, want an encrypted export error", body, err)
		}
	}
}

func TestBitwardenCSV(t *testing.T) {
	res := parse(t, sample(t, "bitwarden.csv"), "bitwarden.csv", "", "bitwarden_csv", 2)
	check(t, res.Entries[0], want{kind: KindLogin, name: "File server", username: "svc-backup", password: "not-a-real-pass-2",
		uri: "https://fs.example.test", folder: "Servers", otp: otpSecret,
		notes: []string{"Line one\nLine two", "https://fs2.example.test", "Rack: B2", "Asset: 1001"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindNote, name: "Door codes", notes: []string{"Front door changes in May"}, suggested: true})

	org := parse(t, sample(t, "bitwarden_org.csv"), "org.csv", "", "bitwarden_csv", 1)
	check(t, org.Entries[0], want{kind: KindLogin, name: "Router", username: "admin", password: "not-a-real-pass-3", uri: "http://192.168.1.1",
		folder: "Client A", suggested: true})
}

func TestLastPassCSV(t *testing.T) {
	res := parse(t, sample(t, "lastpass.csv"), "lastpass.csv", "", "lastpass_csv", 4)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Webmail", username: "pat@example.test", password: "not-a-real-pass-4",
		uri: "https://mail.example.test/", folder: "Email/Shared", notes: []string{"Shared mailbox"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindOther, name: "DB server", username: "sa", password: "not-a-real-pass-5", uri: "db01.example.test",
		folder: "Servers", notes: []string{"Rotate quarterly\nsecond line"}, notNotes: []string{"NoteType", "Language", "Password"}, suggested: true})
	check(t, res.Entries[2], want{kind: KindNote, name: "Plain note", notes: []string{"Just a plain note"}, suggested: true})
	check(t, res.Entries[3], want{kind: KindPayment, name: "Travel card", notes: []string{"Name on Card: Pat Example"}, reason: "Payment details"})
}

func TestOnePasswordCSV(t *testing.T) {
	res := parse(t, sample(t, "1password.csv"), "1password.csv", "", "1password_csv", 2)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Portal", username: "pat", password: "not-a-real-pass-6", uri: "https://portal.example.test",
		folder: "Clients", otp: otpSecret, notes: []string{"Main portal"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindLogin, name: "Old VPN", username: "pat", password: "not-a-real-pass-7", uri: "https://vpn.example.test",
		reason: "Archived"})
}

func TestOnePassword1PUX(t *testing.T) {
	data := zipOf(t, map[string][]byte{
		"export.data":       sample(t, "onepux_export.data"),
		"export.attributes": []byte(`{"version":3}`),
		"files/abc__x.pdf":  []byte("not read"),
	})
	res := parse(t, data, "1PasswordExport.1pux", "", "1password_1pux", 3)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Admin center", username: "itadmin", password: "not-a-real-pass-33",
		uri: "https://admin.example.test", folder: "Shared IT", otp: otpSecret,
		notes:    []string{"Main tenant", "https://portal2.example.test", "tenant id: contoso-test", "recovery code: not-a-real-code"},
		notNotes: []string{"✓"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindOther, name: "Old server", username: "root", password: "not-a-real-pass-34",
		uri: "ssh://old.example.test", folder: "Shared IT", reason: "Archived"})
	check(t, res.Entries[2], want{kind: KindIdentity, name: "Passport", folder: "Shared IT", notes: []string{"number: X1234567"}, reason: "Personal information"})

	// The JSON taken out of the 1PUX reads the same.
	parse(t, sample(t, "onepux_export.data"), "export.data", "", "1password_1pux", 3)
}

func TestKeePassXCCSV(t *testing.T) {
	res := parse(t, sample(t, "keepassxc.csv"), "keepassxc.csv", "", "keepassxc_csv", 3)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Top entry", username: "top", password: "not-a-real-pass-9", suggested: true})
	check(t, res.Entries[1], want{kind: KindLogin, name: "Acme RDP", username: `acme\admin`, password: "not-a-real-pass-10",
		uri: "rdp://acme.example.test", folder: "Clients/Acme", otp: otpSecret, notes: []string{"Jump host"}, notNotes: []string{"Icon", "Created"}, suggested: true})
	check(t, res.Entries[2], want{kind: KindLogin, name: "Deleted thing", username: "x", password: "not-a-real-pass-11", folder: "Recycle Bin",
		reason: "In the recycle bin"})
}

func TestKeePassCSV(t *testing.T) {
	res := parse(t, sample(t, "keepass.csv"), "keepass.csv", "", "keepass_csv", 1)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Printer", username: "admin", password: "not-a-real-pass-12",
		uri: "http://printer.example.test", notes: []string{"Lobby printer"}, suggested: true})
}

func TestKeePassXML(t *testing.T) {
	res := parse(t, sample(t, "keepass2.xml"), "db.xml", "", "keepass_xml", 3)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Root entry", username: "rootuser", password: "not-a-real-pass-29",
		uri: "https://root.example.test", otp: otpSecret, notes: []string{"Line A\nLine B", "Department: IT"}, notNotes: []string{"Old version", "TimeOtp"},
		suggested: true, warnings: 1})
	check(t, res.Entries[1], want{kind: KindLogin, name: "Acme firewall", username: "admin", password: "not-a-real-pass-30",
		uri: "https://alt.example.test", folder: "Clients/Acme", otp: otpSecret, suggested: true})
	check(t, res.Entries[2], want{kind: KindLogin, name: "Binned", password: "not-a-real-pass-31", folder: "Recycle Bin", reason: "In the recycle bin"})

	v1 := parse(t, sample(t, "keepass1.xml"), "old.xml", "", "keepass_xml", 1)
	check(t, v1.Entries[0], want{kind: KindLogin, name: "Old mail", username: "pat", password: "not-a-real-pass-32",
		uri: "https://oldmail.example.test", folder: "Internet/Mail", notes: []string{"Legacy"}, suggested: true})
}

func TestKeePassOTPFields(t *testing.T) {
	if got := keepassOTP(map[string]string{"TimeOtp-Secret": "Hello!\xde\xad\xbe\xef"}); got != otpSecret {
		t.Errorf("TimeOtp-Secret = %q, want %q", got, otpSecret)
	}
	if got := keepassOTP(map[string]string{"TimeOtp-Secret-Hex": "48656c6c6f21deadbeef"}); got != otpSecret {
		t.Errorf("TimeOtp-Secret-Hex = %q", got)
	}
	if got := keepassOTP(map[string]string{"TOTP Seed": otpSecret, "TOTP Settings": "30;6"}); got != otpSecret {
		t.Errorf("TOTP Seed = %q", got)
	}
	got := keepassOTP(map[string]string{"TimeOtp-Secret-Base32": otpSecret, "TimeOtp-Length": "8", "TimeOtp-Algorithm": "HMAC-SHA-256"})
	if _, problem := usableOTP(got); problem == "" || !strings.Contains(problem, "8 digits") || !strings.Contains(problem, "SHA256") {
		t.Errorf("8-digit SHA-256 code: %q -> %q", got, problem)
	}
}

func TestDashlane(t *testing.T) {
	res := parse(t, sample(t, "dashlane.csv"), "credentials.csv", "", "dashlane_csv", 1)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Accounting app", username: "pat@example.test", password: "not-a-real-pass-13",
		uri: "https://books.example.test", folder: "Finance", otp: otpSecret, notes: []string{"Payroll", "Other username: pat-alt"}, suggested: true})

	data := zipOf(t, map[string][]byte{"credentials.csv": sample(t, "dashlane.csv"), "securenotes.csv": sample(t, "dashlane_notes.csv"),
		"payments.csv": []byte("type,name\n")})
	z := parse(t, data, "dashlane.zip", "", "dashlane_csv", 2)
	check(t, z.Entries[1], want{kind: KindNote, name: "Alarm code", folder: "Office", notes: []string{"Use the side panel"}, suggested: true})
	if len(z.Warnings) != 1 || !strings.Contains(z.Warnings[0], "payments.csv") {
		t.Errorf("warnings = %q, want one about payments.csv", z.Warnings)
	}
}

func TestKeeperCSV(t *testing.T) {
	if _, err := Parse(sample(t, "keeper.csv"), "keeper.csv", ""); err == nil || !strings.Contains(err.Error(), "Keeper") {
		t.Errorf("headerless Keeper CSV detected automatically: err = %v, want a hint to choose Keeper", err)
	}
	res := parse(t, sample(t, "keeper.csv"), "keeper.csv", "keeper_csv", "keeper_csv", 2)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Acme switch", username: "admin", password: "not-a-real-pass-14",
		uri: "https://switch.example.test", folder: "Shared Admins/Clients/Acme", otp: otpSecret, notes: []string{"Core switch", "Model: SW-48"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindLogin, name: "Personal mail", username: "pat", password: "not-a-real-pass-15", uri: "https://mail.example.test", suggested: true})

	withHeader := append([]byte("Folder,Title,Login,Password,Website Address,Notes,Shared Folder,Custom Fields\n"), sample(t, "keeper.csv")...)
	parse(t, withHeader, "keeper.csv", "", "keeper_csv", 2)
}

func TestKeeperJSON(t *testing.T) {
	res := parse(t, sample(t, "keeper.json"), "keeper.json", "", "keeper_json", 2)
	check(t, res.Entries[0], want{kind: KindOther, name: "Core DB", username: "dbadmin", password: "not-a-real-pass-16",
		uri: "db.example.test:5432", folder: "Clients/Acme", otp: otpSecret, notes: []string{"Primary", "Database: billing", "Pin code: 0000"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindPayment, name: "Corporate card", notes: []string{"Payment card card number: 4111111111111111"}, reason: "Payment details"})
}

func TestNordPassCSV(t *testing.T) {
	res := parse(t, sample(t, "nordpass.csv"), "nordpass.csv", "", "nordpass_csv", 2)
	if res.Ignored != 1 {
		t.Errorf("ignored = %d, want 1 (the folder record)", res.Ignored)
	}
	check(t, res.Entries[0], want{kind: KindLogin, name: "Billing portal", username: "pat", password: "not-a-real-pass-17",
		uri: "https://billing.example.test", folder: "Office", notes: []string{"Invoices", "https://billing2.example.test", "Account ID: A-42"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindPayment, name: "Spare card", notes: []string{"cardnumber: 4111111111111111", "cvc: 123"}, reason: "Payment details"})
}

func TestProtonPass(t *testing.T) {
	csv := parse(t, sample(t, "protonpass.csv"), "proton.csv", "", "protonpass_csv", 2)
	check(t, csv.Entries[0], want{kind: KindLogin, name: "Help desk", username: "pat", password: "not-a-real-pass-18",
		uri: "https://help.example.test", folder: "Work", otp: otpSecret, notes: []string{"Ticket system", "https://help2.example.test", "Email: pat@example.test"},
		notNotes: []string{"2024-01-01"}, suggested: true})
	check(t, csv.Entries[1], want{kind: KindOther, name: "Shopping alias", username: "alias@example.test", folder: "Personal", reason: "Email alias"})

	json := sample(t, "protonpass.json")
	for _, data := range [][]byte{json, zipOf(t, map[string][]byte{"Proton Pass/data.json": json})} {
		res := parse(t, data, "proton.zip", "", "protonpass_json", 3)
		check(t, res.Entries[0], want{kind: KindLogin, name: "NAS", username: "nasadmin", password: "not-a-real-pass-19", uri: "https://nas.example.test",
			folder: "Work", notes: []string{"Backup target", "Email: it@example.test", "Recovery: not-a-real-code"}, suggested: true})
		check(t, res.Entries[1], want{kind: KindLogin, name: "Old router", username: "admin", password: "not-a-real-pass-20", folder: "Work", reason: "In the trash"})
		check(t, res.Entries[2], want{kind: KindOther, name: "Home Wi-Fi", password: "not-a-real-pass-21", folder: "Personal", notes: []string{"SSID: HomeNet"},
			notNotes: []string{"Security"}, suggested: true})
	}
	if _, err := Parse(zipOf(t, map[string][]byte{"Proton Pass/data.pgp": []byte("x")}), "p.zip", ""); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Errorf("encrypted Proton Pass export: err = %v", err)
	}
}

func TestRoboFormCSV(t *testing.T) {
	res := parse(t, sample(t, "roboform.csv"), "roboform.csv", "", "roboform_csv", 1)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Vendor portal", username: "pat", password: "not-a-real-pass-22",
		uri: "https://vendor.example.test", folder: "Business/Vendors", notes: []string{"Support contracts"}, notNotes: []string{"txt"}, suggested: true})
}

func TestZohoVaultCSV(t *testing.T) {
	res := parse(t, sample(t, "zohovault.csv"), "zoho.csv", "", "zohovault_csv", 1)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Firewall", username: "fwadmin", password: "not-a-real-pass-23", uri: "https://fw.example.test",
		folder: "Network", otp: otpSecret, notes: []string{"Edge", "Support PIN: 9999"}, notNotes: []string{"SecretType", "Classification"}, suggested: true})
}

func TestEnpassJSON(t *testing.T) {
	res := parse(t, sample(t, "enpass.json"), "enpass.json", "", "enpass_json", 2)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Hypervisor", username: "root", password: "not-a-real-pass-24", uri: "https://hv.example.test",
		folder: "Infrastructure", otp: otpSecret, notes: []string{"Cluster A", "E-mail: it@example.test"}, notNotes: []string{"gone"}, suggested: true})
	check(t, res.Entries[1], want{kind: KindLogin, name: "Trashed", password: "not-a-real-pass-25", reason: "In the trash"})
}

func TestBrowsers(t *testing.T) {
	c := parse(t, sample(t, "chrome.csv"), "Chrome Passwords.csv", "", "chrome_csv", 1)
	check(t, c.Entries[0], want{kind: KindLogin, name: "portal.example.test", username: "pat", password: "not-a-real-pass-26",
		uri: "https://portal.example.test/login", suggested: true})

	f := parse(t, sample(t, "firefox.csv"), "logins.csv", "", "firefox_csv", 1)
	check(t, f.Entries[0], want{kind: KindLogin, name: "example.test", username: "pat", password: "not-a-real-pass-27", uri: "https://www.example.test", suggested: true})
	if f.Entries[0].PasswordChanged == nil || f.Entries[0].PasswordChanged.Year() != 2023 {
		t.Errorf("Firefox password changed = %v, want a 2023 time", f.Entries[0].PasswordChanged)
	}

	s := parse(t, sample(t, "safari.csv"), "Passwords.csv", "", "safari_csv", 1)
	check(t, s.Entries[0], want{kind: KindLogin, name: "example.test (pat)", username: "pat", password: "not-a-real-pass-8", uri: "https://example.test/",
		notes: []string{"One-time code: otpauth://"}, suggested: true, warnings: 1})
	if !strings.Contains(s.Entries[0].Warnings[0], "8 digits") {
		t.Errorf("warning = %q, want one about 8 digits", s.Entries[0].Warnings[0])
	}
}

func TestGenericCSV(t *testing.T) {
	res := parse(t, sample(t, "generic.csv"), "export.csv", "", "generic_csv", 1)
	check(t, res.Entries[0], want{kind: KindLogin, name: "Switch", username: "admin", password: "not-a-real-pass-28", uri: "https://sw.example.test",
		folder: "Network", notes: []string{"Closet", "Asset tag: SW-1"}, suggested: true})
}

func TestChosenFormatMustMatch(t *testing.T) {
	if _, err := Parse(sample(t, "chrome.csv"), "x.csv", "lastpass_csv"); err == nil || !strings.Contains(err.Error(), "LastPass") {
		t.Errorf("Chrome CSV read as LastPass: err = %v", err)
	}
	if _, err := Parse(sample(t, "chrome.csv"), "x.csv", "nonsense"); err == nil {
		t.Error("an unknown format was accepted")
	}
	// A format that a header also matches can be chosen by hand: the Chrome file read with the generic reader.
	parse(t, sample(t, "chrome.csv"), "x.csv", "generic_csv", "generic_csv", 1)
}

func TestTextEncodings(t *testing.T) {
	csv := "name,url,username,password\nCafé,https://cafe.example.test,pat,pässword\n"
	// UTF-16 LE with a byte order mark, as some Windows tools write.
	u16 := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(csv)) {
		u16 = append(u16, byte(u), byte(u>>8))
	}
	res := parse(t, u16, "x.csv", "", "chrome_csv", 1)
	if res.Entries[0].Name != "Café" || res.Entries[0].Password != "pässword" {
		t.Errorf("UTF-16: %q %q", res.Entries[0].Name, res.Entries[0].Password)
	}
	// Windows-1252.
	cp := []byte(strings.NewReplacer("é", "\xe9", "ä", "\xe4").Replace(csv))
	res = parse(t, cp, "x.csv", "", "chrome_csv", 1)
	if res.Entries[0].Name != "Café" || res.Entries[0].Password != "pässword" || len(res.Warnings) != 1 {
		t.Errorf("Windows-1252: %q %q %q", res.Entries[0].Name, res.Entries[0].Password, res.Warnings)
	}
	// UTF-8 with a byte order mark.
	parse(t, append([]byte{0xEF, 0xBB, 0xBF}, csv...), "x.csv", "", "chrome_csv", 1)
}

func TestRefusals(t *testing.T) {
	cases := map[string][]byte{
		"empty":          []byte("  \n"),
		"kdbx":           {0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5},
		"unknown json":   []byte(`{"hello": "world"}`),
		"unknown csv":    []byte("a,b,c\n1,2,3\n"),
		"broken json":    []byte(`{"encrypted": false, "items": [`),
		"other xml":      []byte(`<?xml version="1.0"?><html></html>`),
		"unknown zip":    zipOf(t, map[string][]byte{"readme.txt": []byte("hi")}),
		"no records":     []byte("name,url,username,password\n"),
		"broken zip":     []byte("PK\x03\x04garbage"),
		"too many items": []byte("name,url,username,password\n" + strings.Repeat("a,https://x.test,u,p\n", MaxItems+1)),
	}
	for name, data := range cases {
		_, err := Parse(data, "x", "")
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if _, ok := err.(*Error); !ok {
			t.Errorf("%s: %T is not a *credimport.Error", name, err)
		}
	}
}

// No error or warning may quote the file: a secret in a malformed record must not reach a message.
func TestMessagesNeverQuoteTheFile(t *testing.T) {
	const secret = "s3cr3t-Zebra-Quartz"
	inputs := [][]byte{
		[]byte(`{"encrypted": false, "items": [{"type": 1, "name": "` + secret + `", "login": {"password": ` + secret + `}}]}`),
		[]byte("name,url,username,password\n\"" + secret + "\"x,u,p\n"),
		[]byte(`<KeePassFile><Root><Group><Entry><String><Key>Password</Key><Value>` + secret + `&bogus;</Value></String></Entry></Group></Root></KeePassFile>`),
		[]byte("name,url,username,password,note,otp\nx,https://x.test,u,p,n,otpauth://totp/x?secret=" + secret + "&digits=8\n"),
		[]byte("name,url,username,password,totp\nx,https://x.test,u,p," + secret + "\n"),
	}
	for i, in := range inputs {
		res, err := Parse(in, "x", "")
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Errorf("input %d: the error quotes the file: %v", i, err)
		}
		if res == nil {
			continue
		}
		for _, w := range res.Warnings {
			if strings.Contains(w, secret) {
				t.Errorf("input %d: a warning quotes the file: %s", i, w)
			}
		}
		for _, e := range res.Entries {
			for _, w := range e.Warnings {
				if strings.Contains(w, secret) {
					t.Errorf("input %d: a warning quotes the file: %s", i, w)
				}
			}
		}
	}
}

func TestNormalize(t *testing.T) {
	long := strings.Repeat("x", maxName+20)
	it := item{name: long, urls: []string{" ", "http://sn", "https://a.test", "https://a.test", "https://b.test"}, password: "p"}
	e, ok := normalize(&it)
	if !ok || len([]rune(e.Name)) != maxName || e.URI != "https://a.test" || !strings.Contains(e.Notes, "Other URLs:\nhttps://b.test") ||
		strings.Count(e.Notes, "https://a.test") != 0 || len(e.Warnings) != 1 {
		t.Errorf("normalize: %+v", e)
	}
	if _, ok := normalize(&item{name: "  "}); ok {
		t.Error("an empty record was kept")
	}
	e, _ = normalize(&item{urls: []string{"https://www.portal.example.test/x"}, password: "p"})
	if e.Name != "portal.example.test" {
		t.Errorf("name from the URL = %q", e.Name)
	}
	e, _ = normalize(&item{name: "n", notes: "only notes"})
	if e.Kind != KindNote {
		t.Errorf("a record with only notes is a %s", e.Kind)
	}
	e, _ = normalize(&item{name: "a\x00b", password: "p", urls: []string{"https://x.test/\x00"}, folder: "f\x00"})
	if e.Name != "ab" || e.URI != "https://x.test/" || e.Folder != "f" {
		t.Errorf("NUL characters kept: %q %q %q", e.Name, e.URI, e.Folder)
	}
	e, _ = normalize(&item{name: "n", password: "p", folder: ` \Clients\\Acme/ `})
	if e.Folder != "Clients/Acme" {
		t.Errorf("folder = %q", e.Folder)
	}
}

func TestHumanize(t *testing.T) {
	for in, want := range map[string]string{
		"cardholderName": "Cardholder name", "postal_code": "Postal code", "$pinCode": "Pin code", "ssn": "SSN",
		"expMonth": "Expiration month", "licenseNumber": "License number", "URLPath": "Url path",
	} {
		if got := humanize(in); got != want {
			t.Errorf("humanize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEveryFormatHasALabelAndAParser(t *testing.T) {
	seen := map[string]bool{}
	for _, f := range Formats {
		if seen[f.ID] {
			t.Errorf("%s listed twice", f.ID)
		}
		seen[f.ID] = true
		switch f.ID {
		case "bitwarden_json", "keeper_json", "protonpass_json", "enpass_json", "1password_1pux", "keepass_xml", "keeper_csv":
		default:
			if csvSpecByID(f.ID) == nil {
				t.Errorf("%s has no parser", f.ID)
			}
		}
	}
	for _, s := range csvSpecs {
		if !seen[s.id] {
			t.Errorf("%s is not in Formats", s.id)
		}
	}
}
