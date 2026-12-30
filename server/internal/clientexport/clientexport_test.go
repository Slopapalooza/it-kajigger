package clientexport

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"kajigger/internal/aeszip"
	"kajigger/internal/aeszip/ziptest"
	"kajigger/internal/kdbx"
	"kajigger/internal/kdbx/kdbxtest"
	"kajigger/internal/netbox"
)

func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"Report.pdf":                       "Report.pdf",
		"../../etc/passwd":                 ".._.._etc_passwd",
		`C:\Windows\x`:                     "C__Windows_x",
		"..":                               "none",
		"":                                 "none",
		" . ":                              "none",
		"What? <now>|\"yes\"*":             "What_ _now___yes__",
		"line\r\nbreak\ttab":               "line break tab",
		"trailing. . ":                     "trailing",
		"con":                              "_con",
		"NUL.txt":                          "_NUL.txt",
		"com¹.log":                         "_com¹.log",
		"LPT0":                             "_LPT0",
		"e\u0301te\u0301.txt":              "\u00e9t\u00e9.txt", // one spelling of a name, for macOS
		"console.txt":                      "console.txt",
		"a\u202Efdp.exe":                   "afdp.exe",
		"nul\x00l":                         "null",
		"Übersicht – Büro":                 "Übersicht – Büro",
		strings.Repeat("x", 200):           strings.Repeat("x", 80),
		strings.Repeat("ü", 200):           strings.Repeat("ü", 80),
		strings.Repeat("y", 200) + ".docx": strings.Repeat("y", 75) + ".docx",
	} {
		if got := safeName(in, "none"); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPathsStayApart(t *testing.T) {
	var n nameSet
	for _, c := range []struct {
		dir        []string
		name, want string
	}{
		{nil, "a.txt", "a.txt"},
		{nil, "A.TXT", "A 2.TXT"},
		{nil, "a.txt", "a 3.txt"},
		{[]string{"Docs"}, "a.txt", "Docs/a.txt"},
		{[]string{"Docs"}, "b.txt", "Docs/b.txt"},
		{[]string{"docs"}, "b.txt", "docs 2/b.txt"},       // another folder, which Windows would take for the first
		{[]string{own + "Docs"}, "b.txt", "Docs 3/b.txt"}, // a folder of the export's own
		{[]string{"a:b"}, "x", "a_b/x"},
		{[]string{"a?b"}, "x", "a_b 2/x"},
		{nil, "docs", "docs 4"},                          // a folder has the name
		{[]string{"a.txt"}, "x", "a.txt 2/x"},            // a file has it
		{[]string{"..", "/"}, "../up", "Folder/_/.._up"}, // never out of the folder
		{nil, "Version 1. final notes", "Version 1. final notes"},
		{nil, "Version 1. final notes", "Version 1. final notes 2"},
	} {
		if got := n.file(c.dir, c.name, "none"); got != c.want {
			t.Errorf("file(%q, %q) = %q, want %q", c.dir, c.name, got, c.want)
		}
	}
}

// Folders nested without end still make a path that programs can unpack, and the same folder is the same path.
func TestDeepFolders(t *testing.T) {
	var n nameSet
	var deep []string
	for range 40 {
		deep = append(deep, strings.Repeat("folder ", 10))
	}
	one, two := n.file(deep, "a.txt", "none"), n.file(deep, "b.txt", "none")
	if len(one) > maxFolders+maxName || path.Dir(one) != path.Dir(two) {
		t.Errorf("%d characters: %q and %q", len(one), one, two)
	}
	if up := n.file(deep[:2], "c.txt", "none"); !strings.HasPrefix(one, path.Dir(up)+"/") {
		t.Errorf("the folder %q moved: %q", path.Dir(up), one)
	}
}

func TestNewKey(t *testing.T) {
	form := regexp.MustCompile(`^([a-km-np-z2-9]{5}-){5}[a-km-np-z2-9]{5}$`)
	seen := map[string]bool{}
	for range 1000 {
		k := newKey()
		if !form.MatchString(k) || seen[k] {
			t.Fatalf("key %q", k)
		}
		seen[k] = true
	}
}

func TestMarkdownText(t *testing.T) {
	for in, want := range map[string]string{
		`\\server\share`:                   `\\\server\share`, // Markdown shows \\server\share
		`a|b`:                              `a\|b`,
		"one\ntwo":                         "one<br>two",
		"<script>x</script>":               "&lt;script>x&lt;/script>",
		`*.example.com`:                    `\*.example.com`,
		`DESKTOP_1 (C:\temp)`:              `DESKTOP_1 (C:\temp)`,
		"ends with \\\nnext":               `ends with \\<br>next`,
		"![x](https://evil.example/p.png)": `!\[x\](https://evil.example/p.png)`,
		"__init__ and a_b":                 `\_\_init\_\_ and a_b`,
		"~~old~~":                          `\~\~old\~\~`,
		"AT&T &lt; &#60; R&D;":             "AT&T &amp;lt; &amp;#60; R&amp;D;",
	} {
		if got := mdText(in); got != want {
			t.Errorf("mdText(%q) = %q, want %q", in, got, want)
		}
	}
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// The whole file: what is in it, that it opens only with its keys, and that a file that is missing on the server is
// reported instead of dropped.
func TestPack(t *testing.T) {
	when := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	stored := map[string]string{digest("map"): "map", digest("photo"): "photo", digest("short"): "shor"}
	src := &source{
		client: "Harborview: Dental", provider: "Example IT",
		overview:     &sheet{heads: []string{"Name", "Phone", "Notes"}, rows: []row{{1, []string{"Harborview: Dental", "555-0100", ""}}}},
		contacts:     &sheet{heads: []string{"Name", "Email", "Notes"}, rows: []row{{1, []string{"Ann | Boss", "ann@example.com", ""}}}},
		vendors:      &sheet{heads: []string{"Name"}},
		certificates: &sheet{heads: []string{"Name"}},
		licenses:     &sheet{heads: []string{"Name"}},
		devices:      &sheet{heads: []string{"Name"}},
		domains: &sheet{heads: []string{"Name", "Registrar", "TXT records"},
			rows: []row{{1, []string{"example.com", "Registrar Inc", "v=spf1 -all\n```\nx"}}}},
		infrastructure: []netbox.ExportTable{{Label: "Sites", Headings: []string{"Name", "Status"}, Rows: [][]string{{"Main office", "Active"}}}},
		articles: []article{
			{1, []string{"Network"}, "Wi-Fi/Guests", "See [the map](/api/v1/files/7/download) and /api/v1/files/99/download\n" +
				"https://ITKJ.example.com/api/v1/files/7/download?download=1 https://elsewhere.example/api/v1/files/7/download https://itkj.example.com/x/api/v1/files/7/download x/api/v1/files/7/download\n", when},
			{2, nil, "Wi-Fi/Guests", "Another one", when},
		},
		files: []file{
			{7, []string{"Plans (old)"}, "", "floor map.pdf", digest("map"), "Ground floor", 3, when},
			{11, []string{"Tickets"}, "", "map.pdf", digest("map"), "", 3, when},
			{8, []string{"Tickets", "12"}, "Ticket 12: Printer?", "photo.jpg", digest("photo"), "", 5, when},
			{9, nil, "", "gone.txt", digest("gone"), "", 4, when},
			{10, []string{"Tickets", "12"}, "Ticket 12: Printer?", "short.txt", digest("short"), "", 5, when},
		},
		groups: []kdbx.Group{{Name: "Credentials", Entries: []kdbx.Entry{{Title: "Firewall", Username: "admin", Password: "s3cret-value"}}}},
		counts: map[string]int{"credentials": 1},
	}
	var buf bytes.Buffer
	p := &packer{ctx: context.Background(), zip: aeszip.NewWriter(&buf, "zip-key"), src: src, now: when, paths: map[int64]string{}, root: "R",
		hosts: hostNames("https://itkj.example.com:8443", "http://localhost:8080"),
		openFile: func(sha string) (io.ReadCloser, int64, error) {
			s, ok := stored[sha]
			if !ok {
				return nil, 0, os.ErrNotExist
			}
			return io.NopCloser(strings.NewReader(s)), int64(len(s)), nil
		}}
	if err := p.write("vault-key"); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("s3cret-value")) || bytes.Contains(buf.Bytes(), []byte("555-0100")) {
		t.Error("the ZIP file holds readable content")
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	var names []string
	for _, f := range zr.File {
		if _, err := ziptest.Open(f, "vault-key"); err == nil {
			t.Errorf("%s opens with the other key", f.Name)
		}
		b, err := ziptest.Open(f, "zip-key")
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		got[f.Name] = string(b)
		names = append(names, f.Name)
	}
	slices.Sort(names)
	want := []string{"R/Documentation/Contacts.md", "R/Documentation/Domains.md", "R/Documentation/Files.md", "R/Documentation/Infrastructure/Sites.md",
		"R/Documentation/Knowledge base/Network/Wi-Fi_Guests.md", "R/Documentation/Knowledge base/Wi-Fi_Guests.md", "R/Documentation/Overview.md",
		"R/Files/Plans (old)/floor map.pdf", "R/Files/Tickets 2/12/photo.jpg", "R/Files/Tickets/map.pdf", "R/Passwords.kdbx", "R/Read me first.txt"}
	if !slices.Equal(names, want) {
		t.Errorf("files:\n%s\nwant:\n%s", strings.Join(names, "\n"), strings.Join(want, "\n"))
	}
	vault, err := kdbxtest.Open([]byte(got["R/Passwords.kdbx"]), "vault-key")
	if err != nil {
		t.Fatal(err)
	}
	if vault["Credentials/Firewall/Password"] != "s3cret-value" {
		t.Errorf("vault: %v", vault)
	}
	for name, text := range map[string]string{
		"R/Documentation/Contacts.md":             "# Contacts\n\n| Name | Email |\n| --- | --- |\n| Ann \\| Boss | ann@example.com |\n",
		"R/Documentation/Domains.md":              "# Domains\n\n## example.com\n\n- **Registrar:** Registrar Inc\n- **TXT records:**\n\n  ````\n  v=spf1 -all\n  ```\n  x\n  ````\n",
		"R/Documentation/Overview.md":             "# Harborview: Dental\n\n- **Phone:** 555-0100\n",
		"R/Documentation/Infrastructure/Sites.md": "# Sites\n\n| Name | Status |\n| --- | --- |\n| Main office | Active |\n",
		"R/Documentation/Knowledge base/Network/Wi-Fi_Guests.md": "# Wi-Fi/Guests\n\nSee [the map](../../../Files/Plans%20%28old%29/floor%20map.pdf) and /api/v1/files/99/download\n" +
			"../../../Files/Plans%20%28old%29/floor%20map.pdf https://elsewhere.example/api/v1/files/7/download https://itkj.example.com/x/api/v1/files/7/download x/api/v1/files/7/download\n",
		"R/Documentation/Files.md": "# Files\n\n| File | Belongs to | Description | Added |\n| --- | --- | --- | --- |\n| Files/Plans (old)/floor map.pdf |  | Ground floor | 2026-12-29 |\n" +
			"| Files/Tickets/map.pdf |  |  | 2026-12-29 |\n| Files/Tickets 2/12/photo.jpg | Ticket 12: Printer? |  | 2026-12-29 |\n",
		"R/Files/Plans (old)/floor map.pdf": "map",
	} {
		if got[name] != text {
			t.Errorf("%s:\n%q\nwant:\n%q", name, got[name], text)
		}
	}
	if readme := got["R/Read me first.txt"]; !strings.Contains(readme, "  1 sign-in\r\n") || !strings.Contains(readme, "Exported on 2026-12-29 by Example IT.") ||
		!strings.Contains(readme, "stored files (3)") {
		t.Errorf("read me:\n%s", readme)
	}
	if len(src.warnings) != 2 || !strings.Contains(src.warnings[0], "gone.txt") || !strings.Contains(src.warnings[1], "Ticket 12: Printer? / short.txt") {
		t.Errorf("warnings: %q", src.warnings)
	}
	if src.counts["files"] != 3 {
		t.Errorf("%d files counted", src.counts["files"])
	}
}

func TestCustomFieldColumns(t *testing.T) {
	s := &sheet{heads: []string{"Name"}, rows: []row{{5, []string{"A"}}, {6, []string{"B"}}}}
	s.addColumns([]customField{
		{id: 1, owner: 6, label: "Rack", value: "R2"},
		{id: 1, owner: 9, label: "Rack", value: "not in the list"},
		{id: 2, owner: 5, label: "PIN", secret: []byte{1}},
		{id: 3, owner: 5, label: "Rack", value: "another field with the same label"},
	})
	want := "| Name | Rack | Rack |\n| --- | --- | --- |\n| A |  | another field with the same label |\n| B | R2 |  |\n"
	if got := s.table(); got != want {
		t.Errorf("table:\n%s\nwant:\n%s", got, want)
	}
}
